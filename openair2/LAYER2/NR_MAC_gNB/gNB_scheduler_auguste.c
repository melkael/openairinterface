/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 *
 * AUGUSTE: online arrival prediction for proactive UL candidate admission.
 *
 * The policy only controls whether a UE is requested as an additional UL
 * candidate.  Resource allocation, MCS selection, HARQ, and grant validation
 * remain in the independently selected MAC-Gyver pipeline stages.
 *
 * The arrival predictor is a pluggable learner, selected by name from the
 * auguste_learner registry (auguste.learner); the operating point (TW, N),
 * the fallback and the SRS behaviour are read from MACRLCs.sched_params
 * ("auguste.<key>=<value>"), see auguste_load_config().
 *
 * SRS pre-sounding (auguste.srs=presound, with AUGUSTE also selected as
 * aperiodic_srs_trigger_policy): the UE is sounded ahead of each predicted
 * proactive window, so that a fresh UL channel estimate is in the MAC when
 * the window's first proactive DCI is built (e.g., for MU-MIMO
 * pairing/precoding).  An SRS in the PUSCH slot itself would be too late: the
 * estimate is only reported after the slot is received, while the DCI is
 * built k2 slots earlier, and the scheduler runs sl_ahead slots ahead of the
 * radio.  The SRS therefore has to be sent at least
 *   lead = k2 + auguste.srs_delay
 * slots before the window; AUGUSTE picks the latest UL slot that satisfies
 * this (freshest estimate).  If the window is predicted too late for that
 * (e.g., RTT shorter than the lead), the SRS rides the window's first
 * proactive grant instead and serves the following grants.
 *
 * auguste.srs=periodic sounds on the first candidate once auguste.srs_period
 * slots elapsed, mimicking OAI's default aperiodic-SRS timer, as a baseline.
 *
 * auguste.srs_reference=1 measures the freshness of the estimate available
 * at the first DCI of every window: a reference SRS is taken with the
 * window's first proactive grant, and its channel is correlated with the
 * estimate the scheduler had when building that DCI.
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

#define AUGUSTE_DL_HISTORY 10

typedef enum {
  AUGUSTE_SRS_OFF = 0, // OAI's default aperiodic-SRS trigger
  AUGUSTE_SRS_PRESOUND,
  AUGUSTE_SRS_PERIODIC,
  AUGUSTE_SRS_DENSE, // every srs_period slots, regardless of traffic
} auguste_srs_mode_t;

typedef struct auguste_learner_s auguste_learner_t;

typedef struct {
  const auguste_learner_t *learner;
  const char *learner_name;
  double alpha;
  int learning_samples;
  int regression_samples;
  int regression_skip;
  int regression_max_rtt;
  int min_bytes;
  int initial_bytes;
  int tw;
  int last_n;
  bool fallback;
  int miss_threshold;
  int unused_limit;
  int idle_timeout;
  auguste_srs_mode_t srs_mode;
  int srs_delay;
  int srs_period;
  bool srs_reference;
  int stats_windows;
} auguste_cfg_t;

typedef enum {
  AUGUSTE_LEARNING = 0,
  AUGUSTE_CONFIDENT,
  AUGUSTE_IDLE,
} auguste_phase_t;

typedef struct {
  int64_t abs_slot;
  uint32_t bytes;
} auguste_dl_sample_t;

/* channel estimate of one SRS occasion, element (u, g, p) as in nr_srs_event_t */
typedef struct {
  bool valid;
  int64_t tx_abs;
  int n_ant; // num_ue_ports * num_gnb_antennas
  int n_prg;
  c32_t *h;
  int cap;
} auguste_chan_t;

typedef struct {
  /// a sounding was requested for the PUSCH slot want_abs
  bool want;
  int64_t want_abs;
  int64_t want_window;
  bool want_late;
  bool want_ops; // operational: the scheduler may use the estimate
  bool want_ref; // reference: ground truth at the window, for the measurement
  /// last operational SRS (pre-sounding or periodic), sounding in tx_abs
  bool valid;
  int64_t window;
  int64_t tx_abs;
  bool late;
  bool rx_ok;
  int64_t last_ops_abs;
  bool last_ops_valid;
  /// recent operational SRS occasions: their reports arrive several slots
  /// after the next occasion may already have been triggered
  int64_t ops_tx[16];
  uint8_t ops_tx_next;
  /// reference SRS of the current window
  bool ref_valid;
  int64_t ref_tx_abs;
  /// estimates
  auguste_chan_t ops_h; // latest operational estimate received
  auguste_chan_t dec_h; // estimate available at the first DCI of the window
  int64_t dec_window;
  /// last window for which the freshness at the first proactive DCI was accounted
  bool reported_valid;
  int64_t reported_window;
  /// statistics
  uint32_t n_windows;
  uint32_t n_ready;
  uint64_t sum_age;
  uint32_t n_late;
  uint32_t n_missing;
  uint32_t n_corr;
  uint32_t n_srs_ops; // SRS occasions usable by the scheduler
  uint32_t n_srs_ref; // SRS occasions taken only as measurement reference
  double sum_rho2_sp;
  double sum_rho2_full;
} auguste_srs_state_t;

typedef struct {
  bool valid;
  NR_UE_info_t *UE;
  rnti_t rnti;
  auguste_phase_t phase;

  uint32_t success_count;
  uint32_t consecutive_misses;
  uint32_t unused_grants;
  int64_t last_touch_abs;

  bool last_reception_valid;
  int64_t last_reception_abs;
  bool last_ul_arrival_valid;
  int64_t last_ul_arrival_abs;

  auguste_dl_sample_t dl_history[AUGUSTE_DL_HISTORY];
  uint8_t dl_count;
  uint8_t dl_next;

  /// expected UL payload (slowly decaying peak of the size of UL bursts,
  /// i.e. data arrivals less than a TDD period apart), to size proactive grants
  double size_est;
  uint32_t burst_bytes;
  int64_t burst_last_abs;
  int64_t burst_first_abs;
  bool burst_first_dapp;

  /* learner state */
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

/* ────────────────────────────────────────────────────────────────────────
 * Learners.  A learner consumes one metric per UL arrival and predicts the
 * offset of the next arrival.  The metric is the DL-to-UL response time when
 * uses_dl is set (offset counted from the latest DL transmission), else the
 * UL inter-arrival time (offset counted from the last UL arrival).  Add a
 * learner by defining an auguste_learner_t and registering it with
 * SCHED_REGISTRY_ADD(auguste_learner, <name>, &<learner>).
 * ──────────────────────────────────────────────────────────────────────── */
struct auguste_learner_s {
  bool uses_dl;
  void (*reset)(auguste_ue_state_t *ue);
  void (*update)(const auguste_cfg_t *cfg, auguste_ue_state_t *ue, double metric, uint32_t dl_size);
  bool (*ready)(const auguste_cfg_t *cfg, const auguste_ue_state_t *ue);
  bool (*predict)(const auguste_ue_state_t *ue, uint32_t dl_size, double *offset);
};
typedef const auguste_learner_t *auguste_learner_ref_t;
SCHED_REGISTRY_DECLARE(auguste_learner, auguste_learner_ref_t);
SCHED_REGISTRY_DEFINE(auguste_learner, auguste_learner_ref_t);

static void learner_reset(auguste_ue_state_t *ue)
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

static void ewma_update(const auguste_cfg_t *cfg, auguste_ue_state_t *ue, double value, uint32_t dl_size)
{
  (void)dl_size;
  if (!ue->ewma_valid) {
    ue->ewma = value;
    ue->ewma_valid = true;
  } else {
    ue->ewma = cfg->alpha * value + (1.0 - cfg->alpha) * ue->ewma;
  }
  ue->ewma_samples++;
}

static bool ewma_ready(const auguste_cfg_t *cfg, const auguste_ue_state_t *ue)
{
  return ue->ewma_valid && ue->ewma_samples >= cfg->learning_samples;
}

static bool ewma_predict(const auguste_ue_state_t *ue, uint32_t dl_size, double *offset)
{
  (void)dl_size;
  if (!ue->ewma_valid)
    return false;
  *offset = ue->ewma;
  return true;
}

static void regression_update(const auguste_cfg_t *cfg, auguste_ue_state_t *ue, double rtt, uint32_t dl_size)
{
  if (ue->regression_trained)
    return;

  ue->regression_seen++;
  if (ue->regression_seen <= cfg->regression_skip || rtt > cfg->regression_max_rtt)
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

  if (ue->regression_count < cfg->regression_samples)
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
        "AUGUSTE UE %04x trained size model: RTT = %.4f * bytes + %.1f slots\n",
        ue->rnti,
        ue->regression_a,
        ue->regression_b);
}

static bool regression_ready(const auguste_cfg_t *cfg, const auguste_ue_state_t *ue)
{
  (void)cfg;
  return ue->regression_trained;
}

static bool regression_predict(const auguste_ue_state_t *ue, uint32_t dl_size, double *offset)
{
  if (!ue->regression_trained)
    return false;
  *offset = ue->regression_a * dl_size + ue->regression_b;
  return true;
}

/* DL-to-UL response time, EWMA (request-response traffic) */
static const auguste_learner_t learner_rtt_ewma = {
    .uses_dl = true, .reset = learner_reset, .update = ewma_update, .ready = ewma_ready, .predict = ewma_predict};
/* UL inter-arrival time, EWMA (periodic UL-only reporting) */
static const auguste_learner_t learner_interarrival_ewma = {
    .uses_dl = false, .reset = learner_reset, .update = ewma_update, .ready = ewma_ready, .predict = ewma_predict};
/* DL-to-UL response time, linear in the DL burst size (cued edge inference) */
static const auguste_learner_t learner_rtt_size_linear = {.uses_dl = true,
                                                          .reset = learner_reset,
                                                          .update = regression_update,
                                                          .ready = regression_ready,
                                                          .predict = regression_predict};
SCHED_REGISTRY_ADD(auguste_learner, rtt_ewma, &learner_rtt_ewma);
SCHED_REGISTRY_ADD(auguste_learner, interarrival_ewma, &learner_interarrival_ewma);
SCHED_REGISTRY_ADD(auguste_learner, rtt_size_linear, &learner_rtt_size_linear);

/* ──────────────────────────────────────────────────────────────────────── */

struct auguste_state_s {
  auguste_ue_state_t ues[MAX_MOBILES_PER_GNB];
};

static auguste_cfg_t auguste_cfg;
static bool auguste_cfg_loaded;

static const auguste_cfg_t *auguste_load_config(const gNB_MAC_INST *mac)
{
  if (auguste_cfg_loaded)
    return &auguste_cfg;
  auguste_cfg_t *c = &auguste_cfg;
  c->learner_name = nr_sched_param_str(mac, "auguste.learner", "rtt_ewma");
  c->learner = auguste_learner_lookup(c->learner_name);
  if (!c->learner) {
    const char *names[16];
    const int n = auguste_learner_list(names, 16);
    char buf[256];
    size_t off = 0;
    buf[0] = 0;
    for (int i = 0; i < n && off < sizeof(buf) - 1; i++)
      off += snprintf(buf + off, sizeof(buf) - off, "%s%s", i ? ", " : "", names[i]);
    AssertFatal(false, "AUGUSTE learner '%s' not registered (registered: %s)\n", c->learner_name, buf);
  }
  c->alpha = nr_sched_param_double(mac, "auguste.alpha", 0.7);
  c->learning_samples = nr_sched_param_int(mac, "auguste.learning_samples", 20);
  c->regression_samples = nr_sched_param_int(mac, "auguste.regression_samples", 60);
  c->regression_skip = nr_sched_param_int(mac, "auguste.regression_skip", 10);
  c->regression_max_rtt = nr_sched_param_int(mac, "auguste.regression_max_rtt", 450);
  c->min_bytes = nr_sched_param_int(mac, "auguste.min_bytes", 200);
  c->initial_bytes = nr_sched_param_int(mac, "auguste.initial_bytes", 400);
  c->tw = nr_sched_param_int(mac, "auguste.tw", 1);
  c->last_n = nr_sched_param_int(mac, "auguste.n", 2);
  c->fallback = nr_sched_param_int(mac, "auguste.fallback", 1) != 0;
  c->miss_threshold = nr_sched_param_int(mac, "auguste.miss_threshold", 5);
  c->unused_limit = nr_sched_param_int(mac, "auguste.unused_limit", 15);
  c->idle_timeout = nr_sched_param_int(mac, "auguste.idle_timeout", 10000);
  const char *srs = nr_sched_param_str(mac, "auguste.srs", "presound");
  if (strcmp(srs, "off") == 0)
    c->srs_mode = AUGUSTE_SRS_OFF;
  else if (strcmp(srs, "periodic") == 0)
    c->srs_mode = AUGUSTE_SRS_PERIODIC;
  else if (strcmp(srs, "presound") == 0)
    c->srs_mode = AUGUSTE_SRS_PRESOUND;
  else if (strcmp(srs, "dense") == 0)
    c->srs_mode = AUGUSTE_SRS_DENSE;
  else
    AssertFatal(false, "auguste.srs must be off, presound, periodic or dense, not '%s'\n", srs);
  c->srs_delay = nr_sched_param_int(mac, "auguste.srs_delay", 8);
  c->srs_period = nr_sched_param_int(mac, "auguste.srs_period", 160);
  c->srs_reference = nr_sched_param_int(mac, "auguste.srs_reference", 0) != 0;
  c->stats_windows = nr_sched_param_int(mac, "auguste.stats_windows", 50);
  AssertFatal(c->tw >= 0 && c->last_n >= 1, "AUGUSTE: invalid TW %d / N %d\n", c->tw, c->last_n);
  LOG_I(NR_MAC,
        "AUGUSTE: learner %s, TW %d, N %d, fallback %d, SRS %s (delay %d, period %d, reference %d)\n",
        c->learner_name,
        c->tw,
        c->last_n,
        c->fallback,
        srs,
        c->srs_delay,
        c->srs_period,
        c->srs_reference);
  auguste_cfg_loaded = true;
  return c;
}

static uint32_t auguste_cycle_slots(const frame_structure_t *fs)
{
  return MAX_FRAME_NUMBER * fs->numb_slots_frame;
}

/* Monotonic slot clock: frame/slot wrap every 1024 frames (10.24 s at
 * 30 kHz), too short for sparse traffic.  Events reach AUGUSTE slightly out
 * of order (DL transmissions, UL results, look-ahead PUSCH slots), so a raw
 * slot is unwrapped to the epoch that puts it within half a cycle of the
 * latest slot seen. */
static int64_t auguste_mono_last = -1;
static uint32_t auguste_raw_last;

static int64_t auguste_abs_slot(const frame_structure_t *fs, frame_t frame, slot_t slot)
{
  const int64_t cycle = auguste_cycle_slots(fs);
  const uint32_t raw = ((uint32_t)frame * fs->numb_slots_frame + slot) % cycle;
  if (auguste_mono_last < 0) {
    auguste_mono_last = raw;
    auguste_raw_last = raw;
    return raw;
  }
  int64_t d = ((int64_t)raw - auguste_raw_last) % cycle;
  if (d > cycle / 2)
    d -= cycle;
  else if (d <= -cycle / 2)
    d += cycle;
  const int64_t mono = auguste_mono_last + d;
  if (d > 0) {
    auguste_mono_last = mono;
    auguste_raw_last = raw;
  }
  return mono;
}

/* Upper bound of a meaningful gap between two related events (60 s at 30 kHz) */
#define AUGUSTE_MAX_GAP_SLOTS 120000

static int64_t auguste_slot_distance(int64_t newer, int64_t older, uint32_t cycle)
{
  (void)cycle;
  return newer - older;
}

static void auguste_transition(const auguste_cfg_t *cfg, auguste_ue_state_t *ue, auguste_phase_t phase, const char *reason)
{
  if (ue->phase == phase)
    return;

  const auguste_phase_t old = ue->phase;
  ue->phase = phase;
  if (phase == AUGUSTE_LEARNING) {
    ue->success_count = 0;
    ue->consecutive_misses = 0;
    ue->unused_grants = 0;
    cfg->learner->reset(ue);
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

static auguste_ue_state_t *auguste_get_ue(NR_UE_info_t *UE, int64_t now)
{
  struct auguste_state_s *state = auguste_get_state(UE->pcell);
  auguste_ue_state_t *free_entry = NULL;
  auguste_ue_state_t *oldest = &state->ues[0];
  const uint32_t cycle = auguste_cycle_slots(&UE->pcell->frame_structure);
  int64_t oldest_age = 0;

  for (int i = 0; i < MAX_MOBILES_PER_GNB; ++i) {
    auguste_ue_state_t *entry = &state->ues[i];
    if (entry->valid && entry->UE == UE && entry->rnti == UE->rnti) {
      entry->last_touch_abs = now;
      return entry;
    }
    if (!entry->valid && !free_entry)
      free_entry = entry;
    if (entry->valid) {
      const int64_t age = auguste_slot_distance(now, entry->last_touch_abs, cycle);
      if (age >= oldest_age) {
        oldest = entry;
        oldest_age = age;
      }
    }
  }

  auguste_ue_state_t *entry = free_entry ? free_entry : oldest;
  free(entry->srs.ops_h.h);
  free(entry->srs.dec_h.h);
  memset(entry, 0, sizeof(*entry));
  entry->valid = true;
  entry->UE = UE;
  entry->rnti = UE->rnti;
  entry->phase = AUGUSTE_LEARNING;
  entry->last_touch_abs = now;
  LOG_D(NR_MAC, "AUGUSTE UE %04x initialized in learning state\n", entry->rnti);
  return entry;
}

static bool auguste_latest_dl(const frame_structure_t *fs, const auguste_ue_state_t *ue, int64_t now, auguste_dl_sample_t *sample)
{
  const uint32_t cycle = auguste_cycle_slots(fs);
  int64_t best_distance = AUGUSTE_MAX_GAP_SLOTS + 1;
  bool found = false;

  for (int i = 0; i < ue->dl_count; ++i) {
    const int64_t distance = auguste_slot_distance(now, ue->dl_history[i].abs_slot, cycle);
    if (distance > 0 && distance <= AUGUSTE_MAX_GAP_SLOTS && distance < best_distance) {
      best_distance = distance;
      *sample = ue->dl_history[i];
      found = true;
    }
  }
  return found;
}

static void auguste_on_dl_tx(gNB_MAC_INST *mac, const nr_dl_tx_event_t *event)
{
  const auguste_cfg_t *cfg = auguste_load_config(mac);
  if (event->is_retx || event->sdu_bytes <= cfg->min_bytes)
    return;

  NR_UE_info_t *UE = find_connected_nr_ue(&mac->UE_info, event->rnti);
  if (!UE)
    return;

  const int64_t now = auguste_abs_slot(&UE->pcell->frame_structure, event->frame, event->slot);
  auguste_ue_state_t *ue = auguste_get_ue(UE, now);
  ue->dl_history[ue->dl_next] = (auguste_dl_sample_t){.abs_slot = now, .bytes = event->sdu_bytes};
  ue->dl_next = (ue->dl_next + 1) % AUGUSTE_DL_HISTORY;
  if (ue->dl_count < AUGUSTE_DL_HISTORY)
    ue->dl_count++;
}

static void auguste_update_from_arrival(const auguste_cfg_t *cfg,
                                        const frame_structure_t *fs,
                                        auguste_ue_state_t *ue,
                                        const nr_ul_grant_result_t *result,
                                        int64_t now)
{
  const uint32_t cycle = auguste_cycle_slots(fs);
  bool metric_valid = false;
  double metric = 0.0;
  uint32_t dl_size = 0;

  if (!cfg->learner->uses_dl && ue->last_ul_arrival_valid) {
    metric = auguste_slot_distance(now, ue->last_ul_arrival_abs, cycle);
    metric_valid = metric > 0 && metric <= AUGUSTE_MAX_GAP_SLOTS;
  } else if (cfg->learner->uses_dl) {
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
      if (cfg->fallback && ue->consecutive_misses >= cfg->miss_threshold)
        auguste_transition(cfg, ue, AUGUSTE_LEARNING, "consecutive reactive arrivals");
    }
  }

  if (!metric_valid)
    return;

  cfg->learner->update(cfg, ue, metric, dl_size);

  if (ue->phase == AUGUSTE_LEARNING) {
    ue->success_count++;
    if (cfg->learner->ready(cfg, ue))
      auguste_transition(cfg, ue, AUGUSTE_CONFIDENT, "learner ready");
  }
}

static void auguste_on_ul_grant_result(gNB_MAC_INST *mac, const nr_ul_grant_result_t *result)
{
  const auguste_cfg_t *cfg = auguste_load_config(mac);
  NR_UE_info_t *UE = find_connected_nr_ue(&mac->UE_info, result->rnti);
  if (!UE)
    return;

  const frame_structure_t *fs = &UE->pcell->frame_structure;
  const int64_t now = auguste_abs_slot(fs, result->frame, result->slot);
  auguste_ue_state_t *ue = auguste_get_ue(UE, now);

  if (!result->crc_ok)
    return;

  /* An UL packet may be split over several grants: data arrivals less than a
   * TDD period apart form a burst, and the arrival is the burst's first
   * grant, once the burst exceeds min_bytes. */
  if (result->user_bytes > 0) {
    const bool same_burst = ue->burst_bytes > 0
                            && auguste_slot_distance(now, ue->burst_last_abs, auguste_cycle_slots(fs)) < fs->numb_slots_period;
    const uint32_t before = same_burst ? ue->burst_bytes : 0;
    if (!same_burst) {
      ue->burst_first_abs = now;
      ue->burst_first_dapp = result->requested_by_dapp && result->round == 0;
    }
    ue->burst_bytes = before + result->user_bytes;
    ue->burst_last_abs = now;
    ue->size_est = fmax(ue->burst_bytes, 0.98 * ue->size_est);

    if (before <= cfg->min_bytes && ue->burst_bytes > cfg->min_bytes) {
      ue->last_reception_abs = ue->burst_first_abs;
      ue->last_reception_valid = true;
      if (ue->phase == AUGUSTE_IDLE)
        auguste_transition(cfg, ue, AUGUSTE_LEARNING, "traffic resumed");
      const nr_ul_grant_result_t first = {.requested_by_dapp = ue->burst_first_dapp};
      auguste_update_from_arrival(cfg, fs, ue, &first, ue->burst_first_abs);
    }
    return;
  }

  /* an empty pre-sounding grant is not a misprediction */
  const bool presounding = ue->srs.valid && !ue->srs.late && ue->srs.tx_abs == now;
  if (result->round == 0 && result->user_bytes == 0 && result->requested_by_dapp && ue->phase == AUGUSTE_CONFIDENT
      && !presounding)
    ue->unused_grants++;
}

/* ── SRS freshness measurement ─────────────────────────────────────────── */

static void auguste_chan_store(auguste_chan_t *c, const nr_srs_event_t *ev, int64_t tx_abs)
{
  const int n_ant = ev->num_ue_ports * ev->num_gnb_antennas;
  const int n = n_ant * ev->num_prgs;
  if (c->cap < n) {
    free(c->h);
    c->h = calloc_or_fail(n, sizeof(*c->h));
    c->cap = n;
  }
  const c8_t *m8 = ev->channel_matrix;
  const c16_t *m16 = ev->channel_matrix;
  for (int i = 0; i < n; i++)
    c->h[i] = ev->iq_repr == 0 ? (c32_t){.r = m8[i].r, .i = m8[i].i} : (c32_t){.r = m16[i].r, .i = m16[i].i};
  c->n_ant = n_ant;
  c->n_prg = ev->num_prgs;
  c->tx_abs = tx_abs;
  c->valid = true;
}

static void auguste_chan_copy(auguste_chan_t *dst, const auguste_chan_t *src)
{
  const int n = src->n_ant * src->n_prg;
  if (dst->cap < n) {
    free(dst->h);
    dst->h = calloc_or_fail(n, sizeof(*dst->h));
    dst->cap = n;
  }
  memcpy(dst->h, src->h, n * sizeof(*dst->h));
  dst->n_ant = src->n_ant;
  dst->n_prg = src->n_prg;
  dst->tx_abs = src->tx_abs;
  dst->valid = src->valid;
}

/* Squared correlation coefficient between two channel estimates: per PRG over
 * the antenna dimension (spatial, the quantity that matters for precoding
 * and MU-MIMO pairing), averaged over PRGs; and over the full vector. */
static bool auguste_chan_corr(const auguste_chan_t *a, const auguste_chan_t *b, double *rho2_sp, double *rho2_full)
{
  if (!a->valid || !b->valid || a->n_ant != b->n_ant || a->n_prg != b->n_prg)
    return false;
  double sum_sp = 0.0;
  int n_sp = 0;
  double xf_r = 0, xf_i = 0, paf = 0, pbf = 0;
  for (int p = 0; p < a->n_prg; p++) {
    double x_r = 0, x_i = 0, pa = 0, pb = 0;
    for (int k = 0; k < a->n_ant; k++) {
      const c32_t ha = a->h[k * a->n_prg + p];
      const c32_t hb = b->h[k * b->n_prg + p];
      // conj(ha) * hb
      x_r += (double)ha.r * hb.r + (double)ha.i * hb.i;
      x_i += (double)ha.r * hb.i - (double)ha.i * hb.r;
      pa += (double)ha.r * ha.r + (double)ha.i * ha.i;
      pb += (double)hb.r * hb.r + (double)hb.i * hb.i;
    }
    xf_r += x_r;
    xf_i += x_i;
    paf += pa;
    pbf += pb;
    if (pa > 0 && pb > 0) {
      sum_sp += (x_r * x_r + x_i * x_i) / (pa * pb);
      n_sp++;
    }
  }
  if (n_sp == 0 || paf <= 0 || pbf <= 0)
    return false;
  *rho2_sp = sum_sp / n_sp;
  *rho2_full = (xf_r * xf_r + xf_i * xf_i) / (paf * pbf);
  return true;
}

static void auguste_on_srs(gNB_MAC_INST *mac, const nr_srs_event_t *event)
{
  const auguste_cfg_t *cfg = auguste_load_config(mac);
  NR_UE_info_t *UE = find_connected_nr_ue(&mac->UE_info, event->rnti);
  if (!UE)
    return;
  const frame_structure_t *fs = &UE->pcell->frame_structure;
  const int64_t now = auguste_abs_slot(fs, event->frame, event->slot);
  auguste_ue_state_t *ue = auguste_get_ue(UE, now);
  auguste_srs_state_t *srs = &ue->srs;

  if (srs->valid && srs->tx_abs == now)
    srs->rx_ok = true;

  if (!event->channel_matrix)
    return;

  bool ops_event = cfg->srs_mode == AUGUSTE_SRS_OFF && !(srs->ref_tx_abs == now && cfg->srs_reference);
  for (int i = 0; i < sizeofArray(srs->ops_tx) && cfg->srs_mode != AUGUSTE_SRS_OFF; i++)
    ops_event |= srs->last_ops_valid && srs->ops_tx[i] == now;
  if (ops_event)
    srs->n_srs_ops++;
  else
    srs->n_srs_ref++;

  /* reference first: correlate with the estimate the scheduler had */
  if (srs->ref_valid && srs->ref_tx_abs == now) {
    srs->ref_valid = false;
    auguste_chan_t ref = {0};
    auguste_chan_store(&ref, event, now);
    double rho2_sp, rho2_full;
    const uint32_t cycle = auguste_cycle_slots(fs);
    if (srs->dec_h.valid && auguste_chan_corr(&srs->dec_h, &ref, &rho2_sp, &rho2_full)) {
      const int64_t age = auguste_slot_distance(now, srs->dec_h.tx_abs, cycle);
      srs->n_corr++;
      srs->sum_rho2_sp += rho2_sp;
      srs->sum_rho2_full += rho2_full;
      LOG_I(NR_MAC,
            "AUGSRS,%04x,%ld,%ld,%.5f,%.5f,%d,%d\n",
            ue->rnti,
            (long)srs->dec_window,
            (long)age,
            rho2_sp,
            rho2_full,
            ref.n_ant,
            ref.n_prg);
    }
    free(ref.h);
  }

  /* operational SRS: the scheduler may use this estimate from now on */
  if (ops_event)
    auguste_chan_store(&srs->ops_h, event, now);
}

/* ── proactive candidate request and SRS pre-sounding ─────────────────── */

static bool auguste_prediction(const auguste_cfg_t *cfg,
                               const frame_structure_t *fs,
                               const auguste_ue_state_t *ue,
                               int64_t now,
                               double *predicted_abs)
{
  const uint32_t cycle = auguste_cycle_slots(fs);
  double offset;
  if (!cfg->learner->uses_dl) {
    if (!ue->last_ul_arrival_valid || !cfg->learner->predict(ue, 0, &offset))
      return false;
    *predicted_abs = ue->last_ul_arrival_abs + offset;
    return true;
  }

  auguste_dl_sample_t dl;
  if (!auguste_latest_dl(fs, ue, now, &dl) || !cfg->learner->predict(ue, dl.bytes, &offset))
    return false;
  *predicted_abs = dl.abs_slot + offset;
  return true;
}

/* True if the proactive window `window` is already covered by the SRS that
 * was triggered (windows that drift by less than a period count as the same) */
static bool auguste_srs_covers(const auguste_srs_state_t *srs, int64_t window, uint32_t period, uint32_t cycle)
{
  (void)cycle;
  if (!srs->valid)
    return false;
  const int64_t d = window - srs->window;
  return d < period && d > -(int64_t)period;
}

/* Account, at the first proactive DCI of a window, whether a fresh channel
 * estimate was already available, and how old it was.  Returns true the
 * first time a window is seen. */
static bool auguste_srs_account_window(const auguste_cfg_t *cfg,
                                       auguste_ue_state_t *ue,
                                       int64_t window,
                                       int64_t now,
                                       uint32_t period,
                                       uint32_t cycle)
{
  auguste_srs_state_t *srs = &ue->srs;
  if (srs->reported_valid && srs->reported_window == window)
    return false;
  srs->reported_valid = true;
  srs->reported_window = window;
  srs->n_windows++;
  /* snapshot of the estimate the scheduler has now */
  auguste_chan_copy(&srs->dec_h, &srs->ops_h);
  srs->dec_window = window;
  if (cfg->srs_mode == AUGUSTE_SRS_PRESOUND) {
    if (auguste_srs_covers(srs, window, period, cycle) && srs->rx_ok) {
      const int64_t age = auguste_slot_distance(now, srs->tx_abs, cycle);
      srs->n_ready++;
      srs->sum_age += age;
    } else if (auguste_srs_covers(srs, window, period, cycle) && !srs->late) {
      srs->n_missing++;
    }
  } else if (srs->ops_h.valid) {
    srs->n_ready++;
    srs->sum_age += auguste_slot_distance(now, srs->ops_h.tx_abs, cycle);
  }
  if (srs->n_windows % cfg->stats_windows == 0)
    LOG_I(NR_MAC,
          "AUGUSTE UE %04x SRS: %u windows, estimate available at first DCI %u (mean age %.1f slots), "
          "late (sounded with first grant) %u, pre-sounded but not received in time %u, "
          "freshness vs reference: n %u mean rho2 spatial %.4f full %.4f, SRS occasions ops %u ref %u\n",
          ue->rnti,
          srs->n_windows,
          srs->n_ready,
          srs->n_ready ? (double)srs->sum_age / srs->n_ready : 0.0,
          srs->n_late,
          srs->n_missing,
          srs->n_corr,
          srs->n_corr ? srs->sum_rho2_sp / srs->n_corr : 0.0,
          srs->n_corr ? srs->sum_rho2_full / srs->n_corr : 0.0,
          srs->n_srs_ops,
          srs->n_srs_ref);
  return true;
}

static void auguste_want_srs(auguste_srs_state_t *srs, int64_t now, int64_t window, bool ops, bool ref, bool late)
{
  if (!srs->want || srs->want_abs != now) {
    srs->want = true;
    srs->want_abs = now;
    srs->want_ops = false;
    srs->want_ref = false;
    srs->want_late = false;
  }
  srs->want_window = window;
  srs->want_ops |= ops;
  srs->want_ref |= ref;
  srs->want_late |= late;
}

static bool auguste_should_add_ul_candidate(gNB_MAC_INST *mac, const nr_ul_candidate_context_t *context)
{
  const auguste_cfg_t *cfg = auguste_load_config(mac);
  nr_cell_sched_t *cell = context->UE->pcell;
  const frame_structure_t *fs = &cell->frame_structure;
  const int64_t now = auguste_abs_slot(fs, context->frame, context->slot);
  auguste_ue_state_t *ue = auguste_get_ue(context->UE, now);
  const uint32_t cycle = auguste_cycle_slots(fs);

  ue->srs.want = false;
  /* size proactive grants for the expected payload plus MAC headers/BSR */
  const uint32_t expected = ue->size_est > 0 ? ue->size_est : cfg->initial_bytes;
  *context->requested_bytes = expected + expected / 8 + 16;

  /* dense periodic sounding, independent of the traffic: a default grant
   * carries the SRS (OAI cannot trigger an SRS without a PUSCH) */
  const bool dense_now = cfg->srs_mode == AUGUSTE_SRS_DENSE
                         && (!ue->srs.last_ops_valid || now - ue->srs.last_ops_abs >= cfg->srs_period)
                         && nr_aperiodic_srs_slot_ok(cell, context->slot)
                         && nr_aperiodic_srs_trigger_state(cell, context->UE, context->k2) > 0;
  if (dense_now)
    auguste_want_srs(&ue->srs, now, now, true, false, false);

  if (ue->phase == AUGUSTE_LEARNING && ue->last_reception_valid
      && auguste_slot_distance(now, ue->last_reception_abs, cycle) > cfg->idle_timeout)
    auguste_transition(cfg, ue, AUGUSTE_IDLE, "UL inactivity");

  if (ue->phase == AUGUSTE_IDLE) {
    *context->requested_bytes = 0;
    return dense_now;
  }
  if (ue->phase == AUGUSTE_LEARNING)
    return true;

  if (cfg->fallback && ue->unused_grants > cfg->unused_limit) {
    auguste_transition(cfg, ue, AUGUSTE_LEARNING, "too many unused proactive grants");
    return true;
  }

  double predicted_abs;
  if (!auguste_prediction(cfg, fs, ue, now, &predicted_abs)) {
    auguste_transition(cfg, ue, AUGUSTE_LEARNING, "prediction unavailable");
    return true;
  }

  const uint32_t period = fs->numb_slots_period;
  if (period == 0)
    return false;
  const int64_t current_period = now / period;
  const int64_t predicted_period = (int64_t)floor(predicted_abs / period);
  const int64_t period_distance = llabs(current_period - predicted_period);

  const uint32_t last_n = cfg->last_n < period ? cfg->last_n : period;
  const bool in_window = period_distance <= cfg->tw && now % period >= period - last_n;

  /* The proactive window starts in the last N slots of the period TW
   * periods before the predicted one. */
  const int64_t first_period = predicted_period - cfg->tw;
  const int64_t window = first_period * period + (period - last_n);
  const bool can_sound = nr_aperiodic_srs_slot_ok(cell, context->slot)
                         && nr_aperiodic_srs_trigger_state(cell, context->UE, context->k2) > 0;

  const bool first_of_window = in_window && auguste_srs_account_window(cfg, ue, window, now, period, cycle);
  if (first_of_window && cfg->srs_reference && can_sound)
    auguste_want_srs(&ue->srs, now, window, false, true, false);

  if (cfg->srs_mode == AUGUSTE_SRS_PRESOUND && can_sound && !auguste_srs_covers(&ue->srs, window, period, cycle)) {
    const int64_t ahead = auguste_slot_distance(window, now, cycle);
    const int64_t lead = context->k2 + cfg->srs_delay;
    /* latest UL slot that still delivers the estimate before the window's
     * first DCI: the scheduler visits UL slots in increasing order, so take
     * the first one within one period of the lead deadline */
    if (ahead >= lead && ahead < lead + period) {
      auguste_want_srs(&ue->srs, now, window, true, false, false);
      /* sized like a proactive grant: if the packet is already there, it goes
       * out whole instead of being fragmented on a default grant */
      return true; // pre-sounding grant
    }
    /* too late to pre-sound: sound with the first proactive grant, so that at
     * least the next grants of the window have a fresh estimate */
    if (in_window)
      auguste_want_srs(&ue->srs, now, window, true, false, true);
  }

  if (dense_now && !in_window)
    *context->requested_bytes = 0; // sounding only: default grant
  return in_window || dense_now;
}

/* Aperiodic-SRS trigger: serve AUGUSTE sounding requests first, else fall
 * back to the default periodic-timer trigger (auguste.srs=off) or to
 * AUGUSTE's own period (auguste.srs=periodic). */
static int auguste_aperiodic_srs_trigger(gNB_MAC_INST *mac,
                                         nr_cell_sched_t *cell,
                                         nr_ul_candidate_t *candidates,
                                         int n_cand,
                                         frame_t sched_frame,
                                         slot_t sched_slot,
                                         int k2)
{
  const auguste_cfg_t *cfg = auguste_load_config(mac);
  if (!nr_aperiodic_srs_slot_ok(cell, sched_slot))
    return 0;

  const frame_structure_t *fs = &cell->frame_structure;
  const uint32_t cycle = auguste_cycle_slots(fs);
  const int64_t now = auguste_abs_slot(fs, sched_frame, sched_slot);
  nr_ul_candidate_t *periodic = NULL;
  auguste_ue_state_t *periodic_ue = NULL;
  FOR_EACH_CANDIDATE(cand, candidates, n_cand)
  {
    if (cand->is_retx)
      continue;
    const int trigger = nr_aperiodic_srs_trigger_state(cell, cand->UE, k2);
    if (trigger <= 0)
      continue;
    auguste_ue_state_t *ue = auguste_get_ue(cand->UE, now);
    auguste_srs_state_t *srs = &ue->srs;
    const bool periodic_due = cfg->srs_mode == AUGUSTE_SRS_PERIODIC
                              && (!srs->last_ops_valid || auguste_slot_distance(now, srs->last_ops_abs, cycle) >= cfg->srs_period);
    if (periodic_due && !periodic) {
      periodic = cand;
      periodic_ue = ue;
    }
    if (!cand->requested_by_dapp || !srs->want || srs->want_abs != now)
      continue;
    cand->sched_srs = trigger;
    srs->want = false;
    if (srs->want_ref) {
      srs->ref_valid = true;
      srs->ref_tx_abs = now;
    }
    if (srs->want_ops || periodic_due) {
      srs->last_ops_valid = true;
      srs->last_ops_abs = now;
      srs->ops_tx[srs->ops_tx_next++ % sizeofArray(srs->ops_tx)] = now;
    }
    if (srs->want_ops) {
      srs->valid = true;
      srs->window = srs->want_window;
      srs->tx_abs = now;
      srs->late = srs->want_late;
      srs->rx_ok = false;
      if (srs->late)
        srs->n_late++;
    }
    LOG_D(NR_MAC,
          "AUGUSTE UE %04x: aperiodic SRS in %d.%d for window %ld (%s%s)\n",
          cand->rnti,
          sched_frame,
          sched_slot,
          (long)srs->want_window,
          srs->want_ops ? (srs->want_late ? "late " : "pre-sounding ") : "",
          srs->want_ref ? "reference" : "");
    return 1; // all UEs share the SRS symbols: one aperiodic SRS per slot
  }

  if (periodic) {
    periodic->sched_srs = nr_aperiodic_srs_trigger_state(cell, periodic->UE, k2);
    periodic_ue->srs.last_ops_valid = true;
    periodic_ue->srs.last_ops_abs = now;
    periodic_ue->srs.ops_tx[periodic_ue->srs.ops_tx_next++ % sizeofArray(periodic_ue->srs.ops_tx)] = now;
    return 1;
  }
  if (cfg->srs_mode == AUGUSTE_SRS_OFF)
    return nr_aperiodic_srs_trigger_default(mac, cell, candidates, n_cand, sched_frame, sched_slot, k2);
  return 0;
}

SCHED_REGISTRY_ADD(dl_tx_observer, auguste, auguste_on_dl_tx);
SCHED_REGISTRY_ADD(ul_grant_result_observer, auguste, auguste_on_ul_grant_result);
SCHED_REGISTRY_ADD(srs_observer, auguste, auguste_on_srs);
SCHED_REGISTRY_ADD(ul_candidate_request, auguste, auguste_should_add_ul_candidate);
SCHED_REGISTRY_ADD(aperiodic_srs_trigger, auguste, auguste_aperiodic_srs_trigger);
