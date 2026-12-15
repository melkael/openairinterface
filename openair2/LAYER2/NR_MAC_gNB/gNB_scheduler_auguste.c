/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 *
 * AUGUSTE: online arrival prediction for proactive UL candidate admission.
 *
 * The policy only controls whether a UE is requested as an additional UL
 * candidate.  Resource allocation, MCS selection, HARQ, and grant validation
 * remain in the independently selected MAC-Gyver pipeline stages.
 *
 * SRS pre-sounding: when aperiodic SRS is configured and AUGUSTE is also
 * selected as aperiodic_srs_trigger_policy, AUGUSTE sounds the UE ahead of
 * each predicted proactive window, so that a fresh UL channel estimate is in
 * the MAC when the window's first proactive DCI is built (e.g., for MU-MIMO
 * pairing/precoding).  An SRS in the PUSCH slot itself would be too late: the
 * estimate is only reported after the slot is received, while the DCI is
 * built k2 slots earlier, and the scheduler runs sl_ahead slots ahead of the
 * radio.  The SRS therefore has to be sent at least
 *   lead = k2 + AUGUSTE_SRS_IND_DELAY_SLOTS
 * slots before the window, AUGUSTE picks the latest full UL slot that
 * satisfies this (freshest estimate).  If the window is predicted too late
 * for that (e.g., RTT shorter than the lead), the SRS rides the window's
 * first proactive grant instead and serves the following grants.
 */

#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "common/utils/LOG/log.h"
#include "LAYER2/NR_MAC_gNB/mac_proto.h"
#include "LAYER2/NR_MAC_gNB/gNB_scheduler_ulsch_default_policies.h"
#include "nr_sched_registries.h"

/* AUGUSTE configuration.  Keep these local to the policy: selecting AUGUSTE
 * must not add application-specific knobs to OAI's generic MAC config. */
#define AUGUSTE_PREDICTOR_RTT_EWMA          0
#define AUGUSTE_PREDICTOR_INTERARRIVAL_EWMA 1
#define AUGUSTE_PREDICTOR_RTT_SIZE_LINEAR   2

#define AUGUSTE_PREDICTOR AUGUSTE_PREDICTOR_RTT_EWMA
#define AUGUSTE_EWMA_ALPHA 0.7
#define AUGUSTE_LEARNING_SAMPLES 20
#define AUGUSTE_REGRESSION_SAMPLES 60
#define AUGUSTE_REGRESSION_SKIP 10
#define AUGUSTE_REGRESSION_MAX_RTT_SLOTS 450
#define AUGUSTE_MIN_PACKET_BYTES 200
#define AUGUSTE_TOLERANCE_PERIODS 1
#define AUGUSTE_LAST_N_SLOTS 2
#define AUGUSTE_MISS_THRESHOLD 5
#define AUGUSTE_UNUSED_GRANT_LIMIT 15
#define AUGUSTE_IDLE_TIMEOUT_SLOTS 10000
#define AUGUSTE_ENABLE_FALLBACK 1
#define AUGUSTE_DL_HISTORY 10

/* Slots between an SRS occasion and its estimate being usable by the
 * scheduler: sl_ahead (default 6) plus L1 SRS processing.  Can be overridden
 * at run time with the environment variable AUGUSTE_SRS_IND_DELAY_SLOTS. */
#define AUGUSTE_SRS_IND_DELAY_SLOTS 8
/* Print the per-UE pre-sounding statistics every that many windows */
#define AUGUSTE_SRS_STATS_WINDOWS 50

typedef enum {
  AUGUSTE_LEARNING = 0,
  AUGUSTE_CONFIDENT,
  AUGUSTE_IDLE,
} auguste_phase_t;

typedef struct {
  uint32_t abs_slot;
  uint32_t bytes;
} auguste_dl_sample_t;

typedef struct {
  /// a pre-sounding was requested for the PUSCH slot want_abs
  bool want;
  uint32_t want_abs;
  uint32_t want_window;
  bool want_late;
  /// the SRS triggered for proactive window `window`, sounding in tx_abs
  bool valid;
  uint32_t window;
  uint32_t tx_abs;
  bool late;
  /// the SRS report for tx_abs reached the MAC
  bool rx_ok;
  /// last window for which the freshness at the first proactive DCI was accounted
  bool reported_valid;
  uint32_t reported_window;
  /// statistics: windows, estimate ready at first DCI (and sum of its age), late, missing
  uint32_t n_windows;
  uint32_t n_ready;
  uint64_t sum_age;
  uint32_t n_late;
  uint32_t n_missing;
} auguste_srs_state_t;

typedef struct {
  bool valid;
  NR_UE_info_t *UE;
  rnti_t rnti;
  auguste_phase_t phase;

  uint32_t success_count;
  uint32_t consecutive_misses;
  uint32_t unused_grants;
  uint32_t last_touch_abs;

  bool last_reception_valid;
  uint32_t last_reception_abs;
  bool last_ul_arrival_valid;
  uint32_t last_ul_arrival_abs;

  auguste_dl_sample_t dl_history[AUGUSTE_DL_HISTORY];
  uint8_t dl_count;
  uint8_t dl_next;

  bool ewma_valid;
  double ewma;
  uint32_t ewma_samples;

  uint32_t regression_seen;
  uint32_t regression_count;
  bool regression_last_size_valid;
  uint32_t regression_last_size;
  double sum_x;
  double sum_y;
  double sum_xy;
  double sum_x2;
  bool regression_trained;
  double regression_a;
  double regression_b;

  auguste_srs_state_t srs;
} auguste_ue_state_t;

struct auguste_state_s {
  auguste_ue_state_t ues[MAX_MOBILES_PER_GNB];
};

static uint32_t auguste_cycle_slots(const frame_structure_t *fs)
{
  return MAX_FRAME_NUMBER * fs->numb_slots_frame;
}

static uint32_t auguste_abs_slot(const frame_structure_t *fs, frame_t frame, slot_t slot)
{
  return ((uint32_t)frame * fs->numb_slots_frame + slot) % auguste_cycle_slots(fs);
}

static uint32_t auguste_slot_distance(uint32_t newer, uint32_t older, uint32_t cycle)
{
  return (newer + cycle - older) % cycle;
}

static int auguste_srs_ind_delay(void)
{
  static int delay = -1;
  if (delay < 0) {
    const char *env = getenv("AUGUSTE_SRS_IND_DELAY_SLOTS");
    delay = env ? atoi(env) : AUGUSTE_SRS_IND_DELAY_SLOTS;
    if (delay < 0)
      delay = AUGUSTE_SRS_IND_DELAY_SLOTS;
    LOG_I(NR_MAC, "AUGUSTE SRS pre-sounding: estimate usable %d slots after the SRS occasion\n", delay);
  }
  return delay;
}

static void auguste_reset_learner(auguste_ue_state_t *ue)
{
  ue->ewma_valid = false;
  ue->ewma = 0.0;
  ue->ewma_samples = 0;

  ue->regression_seen = 0;
  ue->regression_count = 0;
  ue->regression_last_size_valid = false;
  ue->regression_last_size = 0;
  ue->sum_x = 0.0;
  ue->sum_y = 0.0;
  ue->sum_xy = 0.0;
  ue->sum_x2 = 0.0;
  ue->regression_trained = false;
  ue->regression_a = 0.0;
  ue->regression_b = 0.0;
}

static void auguste_transition(auguste_ue_state_t *ue, auguste_phase_t phase, const char *reason)
{
  if (ue->phase == phase)
    return;

  const auguste_phase_t old = ue->phase;
  ue->phase = phase;
  if (phase == AUGUSTE_LEARNING) {
    ue->success_count = 0;
    ue->consecutive_misses = 0;
    ue->unused_grants = 0;
    auguste_reset_learner(ue);
  } else if (phase == AUGUSTE_CONFIDENT) {
    ue->consecutive_misses = 0;
    ue->unused_grants = 0;
  }

  LOG_I(NR_MAC, "AUGUSTE UE %04x state %d -> %d (%s)\n", ue->rnti, old, phase, reason);
}

/* AUGUSTE state hangs off the UE's primary cell generic policy-state pointer
 * (sched_stateful_data), lazy-init'd on first access.  AUGUSTE is currently
 * the only stateful plugin and owns the pointer outright; a second stateful
 * plugin would introduce a shared container here. */
static struct auguste_state_s *auguste_get_state(nr_cell_sched_t *cell)
{
  if (!cell->sched_stateful_data)
    cell->sched_stateful_data = calloc_or_fail(1, sizeof(struct auguste_state_s));
  return (struct auguste_state_s *)cell->sched_stateful_data;
}

static auguste_ue_state_t *auguste_get_ue(NR_UE_info_t *UE, uint32_t now)
{
  struct auguste_state_s *state = auguste_get_state(UE->pcell);
  auguste_ue_state_t *free_entry = NULL;
  auguste_ue_state_t *oldest = &state->ues[0];
  const uint32_t cycle = auguste_cycle_slots(&UE->pcell->frame_structure);
  uint32_t oldest_age = 0;

  for (int i = 0; i < MAX_MOBILES_PER_GNB; ++i) {
    auguste_ue_state_t *entry = &state->ues[i];
    if (entry->valid && entry->UE == UE && entry->rnti == UE->rnti) {
      entry->last_touch_abs = now;
      return entry;
    }
    if (!entry->valid && !free_entry)
      free_entry = entry;
    if (entry->valid) {
      const uint32_t age = auguste_slot_distance(now, entry->last_touch_abs, cycle);
      if (age >= oldest_age) {
        oldest = entry;
        oldest_age = age;
      }
    }
  }

  auguste_ue_state_t *entry = free_entry ? free_entry : oldest;
  memset(entry, 0, sizeof(*entry));
  entry->valid = true;
  entry->UE = UE;
  entry->rnti = UE->rnti;
  entry->phase = AUGUSTE_LEARNING;
  entry->last_touch_abs = now;
  LOG_D(NR_MAC, "AUGUSTE UE %04x initialized in learning state\n", entry->rnti);
  return entry;
}

static bool auguste_latest_dl(const frame_structure_t *fs, const auguste_ue_state_t *ue, uint32_t now, auguste_dl_sample_t *sample)
{
  const uint32_t cycle = auguste_cycle_slots(fs);
  uint32_t best_distance = cycle;
  bool found = false;

  for (int i = 0; i < ue->dl_count; ++i) {
    const uint32_t distance = auguste_slot_distance(now, ue->dl_history[i].abs_slot, cycle);
    if (distance > 0 && distance <= cycle / 2 && distance < best_distance) {
      best_distance = distance;
      *sample = ue->dl_history[i];
      found = true;
    }
  }
  return found;
}

static void auguste_update_ewma(auguste_ue_state_t *ue, double value)
{
  if (!ue->ewma_valid) {
    ue->ewma = value;
    ue->ewma_valid = true;
  } else {
    ue->ewma = AUGUSTE_EWMA_ALPHA * value + (1.0 - AUGUSTE_EWMA_ALPHA) * ue->ewma;
  }
  ue->ewma_samples++;
}

static void auguste_update_regression(auguste_ue_state_t *ue, double rtt, uint32_t dl_size)
{
  if (ue->regression_trained)
    return;

  ue->regression_seen++;
  if (ue->regression_seen <= AUGUSTE_REGRESSION_SKIP || rtt > AUGUSTE_REGRESSION_MAX_RTT_SLOTS)
    return;
  if (ue->regression_last_size_valid && ue->regression_last_size == dl_size)
    return;

  ue->regression_last_size_valid = true;
  ue->regression_last_size = dl_size;
  ue->regression_count++;
  ue->sum_x += dl_size;
  ue->sum_y += rtt;
  ue->sum_xy += dl_size * rtt;
  ue->sum_x2 += (double)dl_size * dl_size;

  if (ue->regression_count < AUGUSTE_REGRESSION_SAMPLES)
    return;

  const double n = ue->regression_count;
  const double denominator = n * ue->sum_x2 - ue->sum_x * ue->sum_x;
  if (fabs(denominator) > 0.001) {
    ue->regression_a = (n * ue->sum_xy - ue->sum_x * ue->sum_y) / denominator;
    ue->regression_b = (ue->sum_y - ue->regression_a * ue->sum_x) / n;
  } else {
    ue->regression_a = 0.0;
    ue->regression_b = ue->sum_y / n;
  }
  ue->regression_trained = true;
  LOG_I(NR_MAC,
        "AUGUSTE UE %04x trained size model: RTT = %.3f * bytes + %.1f slots\n",
        ue->rnti,
        ue->regression_a,
        ue->regression_b);
}

static bool auguste_learner_ready(const auguste_ue_state_t *ue)
{
  if (AUGUSTE_PREDICTOR == AUGUSTE_PREDICTOR_RTT_SIZE_LINEAR)
    return ue->regression_trained;
  return ue->ewma_valid && ue->ewma_samples >= AUGUSTE_LEARNING_SAMPLES;
}

static void auguste_on_dl_tx(gNB_MAC_INST *mac, const nr_dl_tx_event_t *event)
{
  if (event->is_retx || event->sdu_bytes <= AUGUSTE_MIN_PACKET_BYTES)
    return;

  NR_UE_info_t *UE = find_connected_nr_ue(&mac->UE_info, event->rnti);
  if (!UE)
    return;

  const uint32_t now = auguste_abs_slot(&UE->pcell->frame_structure, event->frame, event->slot);
  auguste_ue_state_t *ue = auguste_get_ue(UE, now);
  ue->dl_history[ue->dl_next] = (auguste_dl_sample_t){.abs_slot = now, .bytes = event->sdu_bytes};
  ue->dl_next = (ue->dl_next + 1) % AUGUSTE_DL_HISTORY;
  if (ue->dl_count < AUGUSTE_DL_HISTORY)
    ue->dl_count++;
}

static void auguste_update_from_arrival(const frame_structure_t *fs,
                                        auguste_ue_state_t *ue,
                                        const nr_ul_grant_result_t *result,
                                        uint32_t now)
{
  const uint32_t cycle = auguste_cycle_slots(fs);
  bool metric_valid = false;
  double metric = 0.0;
  uint32_t dl_size = 0;

  if (AUGUSTE_PREDICTOR == AUGUSTE_PREDICTOR_INTERARRIVAL_EWMA && ue->last_ul_arrival_valid) {
    metric = auguste_slot_distance(now, ue->last_ul_arrival_abs, cycle);
    metric_valid = metric <= cycle / 2;
  } else if (AUGUSTE_PREDICTOR != AUGUSTE_PREDICTOR_INTERARRIVAL_EWMA) {
    auguste_dl_sample_t dl;
    if (auguste_latest_dl(fs, ue, now, &dl)) {
      metric = auguste_slot_distance(now, dl.abs_slot, cycle);
      dl_size = dl.bytes;
      metric_valid = true;
    }
  }

  ue->last_ul_arrival_abs = now;
  ue->last_ul_arrival_valid = true;

  if (ue->phase == AUGUSTE_CONFIDENT) {
    if (result->requested_by_dapp) {
      ue->consecutive_misses = 0;
      ue->unused_grants = 0;
    } else {
      ue->consecutive_misses++;
      if (AUGUSTE_ENABLE_FALLBACK && ue->consecutive_misses >= AUGUSTE_MISS_THRESHOLD)
        auguste_transition(ue, AUGUSTE_LEARNING, "consecutive reactive arrivals");
    }
  }

  if (!metric_valid)
    return;

  if (AUGUSTE_PREDICTOR == AUGUSTE_PREDICTOR_RTT_SIZE_LINEAR)
    auguste_update_regression(ue, metric, dl_size);
  else
    auguste_update_ewma(ue, metric);

  if (ue->phase == AUGUSTE_LEARNING) {
    ue->success_count++;
    if (auguste_learner_ready(ue))
      auguste_transition(ue, AUGUSTE_CONFIDENT, "learner ready");
  }
}

static void auguste_on_ul_grant_result(gNB_MAC_INST *mac, const nr_ul_grant_result_t *result)
{
  NR_UE_info_t *UE = find_connected_nr_ue(&mac->UE_info, result->rnti);
  if (!UE)
    return;

  const frame_structure_t *fs = &UE->pcell->frame_structure;
  const uint32_t now = auguste_abs_slot(fs, result->frame, result->slot);
  auguste_ue_state_t *ue = auguste_get_ue(UE, now);

  if (!result->crc_ok)
    return;

  if (result->round == 0 && result->user_bytes > AUGUSTE_MIN_PACKET_BYTES) {
    ue->last_reception_abs = now;
    ue->last_reception_valid = true;
    if (ue->phase == AUGUSTE_IDLE)
      auguste_transition(ue, AUGUSTE_LEARNING, "traffic resumed");
    auguste_update_from_arrival(fs, ue, result, now);
    return;
  }

  /* an empty pre-sounding grant is not a misprediction */
  const bool presounding = ue->srs.valid && !ue->srs.late && ue->srs.tx_abs == now;
  if (result->round == 0 && result->user_bytes == 0 && result->requested_by_dapp && ue->phase == AUGUSTE_CONFIDENT
      && !presounding)
    ue->unused_grants++;
}

static void auguste_on_srs(gNB_MAC_INST *mac, const nr_srs_event_t *event)
{
  NR_UE_info_t *UE = find_connected_nr_ue(&mac->UE_info, event->rnti);
  if (!UE)
    return;
  const uint32_t now = auguste_abs_slot(&UE->pcell->frame_structure, event->frame, event->slot);
  auguste_ue_state_t *ue = auguste_get_ue(UE, now);
  if (ue->srs.valid && ue->srs.tx_abs == now)
    ue->srs.rx_ok = true;
}

static bool auguste_prediction(const frame_structure_t *fs, const auguste_ue_state_t *ue, uint32_t now, double *predicted_abs)
{
  const uint32_t cycle = auguste_cycle_slots(fs);

  if (AUGUSTE_PREDICTOR == AUGUSTE_PREDICTOR_INTERARRIVAL_EWMA) {
    if (!ue->last_ul_arrival_valid || !ue->ewma_valid)
      return false;
    *predicted_abs = fmod(ue->last_ul_arrival_abs + ue->ewma, cycle);
    return true;
  }

  auguste_dl_sample_t dl;
  if (!auguste_latest_dl(fs, ue, now, &dl))
    return false;
  double prediction;
  if (AUGUSTE_PREDICTOR == AUGUSTE_PREDICTOR_RTT_SIZE_LINEAR) {
    if (!ue->regression_trained)
      return false;
    prediction = ue->regression_a * dl.bytes + ue->regression_b;
  } else {
    if (!ue->ewma_valid)
      return false;
    prediction = ue->ewma;
  }
  *predicted_abs = fmod(dl.abs_slot + prediction + cycle, cycle);
  return true;
}

/* True if the proactive window `window` is already covered by the SRS that
 * was triggered (windows that drift by less than a period count as the same) */
static bool auguste_srs_covers(const auguste_srs_state_t *srs, uint32_t window, uint32_t period, uint32_t cycle)
{
  if (!srs->valid)
    return false;
  const uint32_t d = auguste_slot_distance(window, srs->window, cycle);
  return d < period || cycle - d < period;
}

/* Account, at the first proactive DCI of a window, whether the pre-sounded
 * channel estimate was already available, and how old it was. */
static void auguste_srs_account_window(auguste_ue_state_t *ue, uint32_t window, uint32_t now, uint32_t period, uint32_t cycle)
{
  auguste_srs_state_t *srs = &ue->srs;
  if (srs->reported_valid && srs->reported_window == window)
    return;
  srs->reported_valid = true;
  srs->reported_window = window;
  srs->n_windows++;
  if (auguste_srs_covers(srs, window, period, cycle) && srs->rx_ok) {
    const uint32_t age = auguste_slot_distance(now, srs->tx_abs, cycle);
    srs->n_ready++;
    srs->sum_age += age;
    LOG_D(NR_MAC, "AUGUSTE UE %04x window %u: SRS estimate ready, %u slots old at PUSCH\n", ue->rnti, window, age);
  } else if (auguste_srs_covers(srs, window, period, cycle) && !srs->late) {
    srs->n_missing++;
  }
  if (srs->n_windows % AUGUSTE_SRS_STATS_WINDOWS == 0)
    LOG_I(NR_MAC,
          "AUGUSTE UE %04x SRS pre-sounding: %u windows, estimate ready at first DCI %u (mean age %.1f slots), "
          "late (sounded with first grant) %u, triggered but not received in time %u\n",
          ue->rnti,
          srs->n_windows,
          srs->n_ready,
          srs->n_ready ? (double)srs->sum_age / srs->n_ready : 0.0,
          srs->n_late,
          srs->n_missing);
}

static bool auguste_should_add_ul_candidate(gNB_MAC_INST *mac, const nr_ul_candidate_context_t *context)
{
  (void)mac;
  nr_cell_sched_t *cell = context->UE->pcell;
  const frame_structure_t *fs = &cell->frame_structure;
  const uint32_t now = auguste_abs_slot(fs, context->frame, context->slot);
  auguste_ue_state_t *ue = auguste_get_ue(context->UE, now);
  const uint32_t cycle = auguste_cycle_slots(fs);

  ue->srs.want = false;

  if (ue->phase == AUGUSTE_LEARNING && ue->last_reception_valid
      && auguste_slot_distance(now, ue->last_reception_abs, cycle) > AUGUSTE_IDLE_TIMEOUT_SLOTS)
    auguste_transition(ue, AUGUSTE_IDLE, "UL inactivity");

  if (ue->phase == AUGUSTE_IDLE)
    return false;
  if (ue->phase == AUGUSTE_LEARNING)
    return true;

  if (AUGUSTE_ENABLE_FALLBACK && ue->unused_grants > AUGUSTE_UNUSED_GRANT_LIMIT) {
    auguste_transition(ue, AUGUSTE_LEARNING, "too many unused proactive grants");
    return true;
  }

  double predicted_abs;
  if (!auguste_prediction(fs, ue, now, &predicted_abs)) {
    auguste_transition(ue, AUGUSTE_LEARNING, "prediction unavailable");
    return true;
  }

  const uint32_t period = fs->numb_slots_period;
  if (period == 0)
    return false;
  const uint32_t periods_per_cycle = cycle / period;
  const uint32_t current_period = now / period;
  const uint32_t predicted_period = (uint32_t)predicted_abs / period;
  uint32_t period_distance = current_period > predicted_period ? current_period - predicted_period
                                                                : predicted_period - current_period;
  if (period_distance > periods_per_cycle / 2)
    period_distance = periods_per_cycle - period_distance;

  const uint32_t last_n = AUGUSTE_LAST_N_SLOTS < period ? AUGUSTE_LAST_N_SLOTS : period;
  const bool in_window = period_distance <= AUGUSTE_TOLERANCE_PERIODS && now % period >= period - last_n;

  /* SRS pre-sounding.  The proactive window starts in the last N slots of the
   * period TW periods before the predicted one. */
  const uint32_t first_period = (predicted_period + periods_per_cycle - AUGUSTE_TOLERANCE_PERIODS) % periods_per_cycle;
  const uint32_t window = first_period * period + (period - last_n);
  const bool can_sound = nr_aperiodic_srs_slot_ok(cell, context->slot)
                         && nr_aperiodic_srs_trigger_state(cell, context->UE, context->k2) > 0;

  if (in_window)
    auguste_srs_account_window(ue, window, now, period, cycle);

  if (can_sound && !auguste_srs_covers(&ue->srs, window, period, cycle)) {
    const uint32_t ahead = auguste_slot_distance(window, now, cycle);
    const uint32_t lead = context->k2 + auguste_srs_ind_delay();
    /* latest UL slot that still delivers the estimate before the window's
     * first DCI: the scheduler visits UL slots in increasing order, so take
     * the first one within one period of the lead deadline */
    if (ahead <= cycle / 2 && ahead >= lead && ahead < lead + period) {
      ue->srs.want = true;
      ue->srs.want_abs = now;
      ue->srs.want_window = window;
      ue->srs.want_late = false;
      return true; // pre-sounding grant
    }
    /* too late to pre-sound: sound with the first proactive grant, so that at
     * least the next grants of the window have a fresh estimate */
    if (in_window) {
      ue->srs.want = true;
      ue->srs.want_abs = now;
      ue->srs.want_window = window;
      ue->srs.want_late = true;
    }
  }

  return in_window;
}

/* Aperiodic-SRS trigger: serve AUGUSTE pre-sounding requests first, else fall
 * back to the default periodic-timer trigger. */
static int auguste_aperiodic_srs_trigger(gNB_MAC_INST *mac,
                                         nr_cell_sched_t *cell,
                                         nr_ul_candidate_t *candidates,
                                         int n_cand,
                                         frame_t sched_frame,
                                         slot_t sched_slot,
                                         int k2)
{
  if (!nr_aperiodic_srs_slot_ok(cell, sched_slot))
    return 0;

  const frame_structure_t *fs = &cell->frame_structure;
  const uint32_t now = auguste_abs_slot(fs, sched_frame, sched_slot);
  FOR_EACH_CANDIDATE(cand, candidates, n_cand)
  {
    if (cand->is_retx || !cand->requested_by_dapp)
      continue;
    auguste_ue_state_t *ue = auguste_get_ue(cand->UE, now);
    if (!ue->srs.want || ue->srs.want_abs != now)
      continue;
    const int trigger = nr_aperiodic_srs_trigger_state(cell, cand->UE, k2);
    if (trigger <= 0)
      continue;
    cand->sched_srs = trigger;
    ue->srs.want = false;
    ue->srs.valid = true;
    ue->srs.window = ue->srs.want_window;
    ue->srs.tx_abs = now;
    ue->srs.late = ue->srs.want_late;
    ue->srs.rx_ok = false;
    if (ue->srs.late)
      ue->srs.n_late++;
    LOG_D(NR_MAC,
          "AUGUSTE UE %04x: aperiodic SRS in %d.%d for window %u (%s)\n",
          cand->rnti,
          sched_frame,
          sched_slot,
          ue->srs.window,
          ue->srs.late ? "late, with first proactive grant" : "pre-sounding");
    return 1; // all UEs share the SRS symbols: one aperiodic SRS per slot
  }

  return nr_aperiodic_srs_trigger_default(mac, cell, candidates, n_cand, sched_frame, sched_slot, k2);
}

SCHED_REGISTRY_ADD(dl_tx_observer, auguste, auguste_on_dl_tx);
SCHED_REGISTRY_ADD(ul_grant_result_observer, auguste, auguste_on_ul_grant_result);
SCHED_REGISTRY_ADD(srs_observer, auguste, auguste_on_srs);
SCHED_REGISTRY_ADD(ul_candidate_request, auguste, auguste_should_add_ul_candidate);
SCHED_REGISTRY_ADD(aperiodic_srs_trigger, auguste, auguste_aperiodic_srs_trigger);
