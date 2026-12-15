/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 *
 * grant_stats: UL grant-result observer logging, per UE, the cumulative
 * number of PUSCH occasions (i.e., UL slots in which the UE was scheduled,
 * including retransmissions) and of those that carried no user data.  The
 * UL resource overhead of a scheduling policy over a time interval is the
 * increase of `grants` divided by the number of UL slots in that interval.
 * One line per UE every 100 frames (1 s at 30 kHz):
 *   GRANTSTATS,<rnti>,<frame>,<grants>,<empty>,<user_bytes>
 * With sched_params "grant_stats.trace=1", additionally one line per decoded
 * grant carrying user data:
 *   GRANT,<rnti>,<frame>,<slot>,<round>,<tb_size>,<user_bytes>,<requested_by_dapp>
 */

#include "common/utils/LOG/log.h"
#include "LAYER2/NR_MAC_gNB/mac_proto.h"
#include "nr_sched_registries.h"

typedef struct {
  rnti_t rnti;
  uint64_t grants;
  uint64_t empty;
  uint64_t user_bytes;
  int last_log_frame;
} grant_stats_ue_t;

static grant_stats_ue_t grant_stats[MAX_MOBILES_PER_GNB];

static void grant_stats_on_ul_grant_result(gNB_MAC_INST *mac, const nr_ul_grant_result_t *result)
{
  static int trace = -1;
  if (trace < 0)
    trace = nr_sched_param_int(mac, "grant_stats.trace", 0);
  if (trace && result->crc_ok && result->user_bytes > 0)
    LOG_I(NR_MAC,
          "GRANT,%04x,%d,%d,%d,%u,%u,%d\n",
          result->rnti,
          result->frame,
          result->slot,
          result->round,
          result->tb_size,
          result->user_bytes,
          result->requested_by_dapp);
  grant_stats_ue_t *s = NULL;
  for (int i = 0; i < MAX_MOBILES_PER_GNB && !s; i++)
    if (grant_stats[i].rnti == result->rnti)
      s = &grant_stats[i];
  for (int i = 0; i < MAX_MOBILES_PER_GNB && !s; i++)
    if (grant_stats[i].rnti == 0) {
      s = &grant_stats[i];
      *s = (grant_stats_ue_t){.rnti = result->rnti, .last_log_frame = result->frame};
    }
  if (!s)
    return;
  s->grants++;
  if (result->crc_ok && result->user_bytes == 0)
    s->empty++;
  s->user_bytes += result->user_bytes;
  if ((result->frame - s->last_log_frame + MAX_FRAME_NUMBER) % MAX_FRAME_NUMBER >= 100) {
    s->last_log_frame = result->frame;
    LOG_I(NR_MAC,
          "GRANTSTATS,%04x,%d,%lu,%lu,%lu\n",
          result->rnti,
          result->frame,
          (unsigned long)s->grants,
          (unsigned long)s->empty,
          (unsigned long)s->user_bytes);
  }
}

SCHED_REGISTRY_ADD(ul_grant_result_observer, grant_stats, grant_stats_on_ul_grant_result);
