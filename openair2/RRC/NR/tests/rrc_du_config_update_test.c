/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "common/utils/utils.h" // for calloc_or_fail
#include "common/utils/assertions.h" // for AssertFatal
#include "common/ran_context.h" // for RC
#include "openair2/RRC/NR/rrc_cell_management.h" // for rrc_add_du, rrc_add_cell
#include "openair2/RRC/NR/rrc_gNB_du.h" // for rrc_gNB_process_f1_du_configuration_update
#include "openair2/RRC/NR/rrc_gNB_UE_context.h" // for the UE tree
#include "openair2/RRC/NR/rrc_gNB_NGAP.h" // for rrc_gNB_send_NGAP_UE_CONTEXT_RELEASE_REQ
#include "openair2/RRC/NR/nr_rrc_proto.h" // for rrc_add_nsa_user
#include "openair2/RRC/NR/MESSAGES/asn1_msg.h" // for do_SIB2_NR
#include "openair2/F1AP/f1ap_common.h" // for F1AP_get_next_transaction_identifier
#include "common/utils/LOG/log.h"
#include "common/utils/ds/seq_arr.h"

static const sctp_assoc_t ASSOC_ID_DU = 8;
static const uint64_t DU_ID = 1001;
static const uint64_t CELL_ID = 12345678;
static const uint64_t CELL_ID_UNKNOWN = 99999999;
static const uint16_t PCI = 10;

// Mock functions and variables: rrc_gNB_du.c needs these, but the tests below do not reach them
RAN_CONTEXT_t RC;
configmodule_interface_t *uniqCfg = NULL;
softmodem_params_t *get_softmodem_params(void)
{
  return NULL;
}
int rrc_gNB_compare_ue_rnti_id(rrc_gNB_ue_context_t *c1_pP, rrc_gNB_ue_context_t *c2_pP)
{
  return (c1_pP->ue_context.rrc_ue_id > c2_pP->ue_context.rrc_ue_id) - (c1_pP->ue_context.rrc_ue_id < c2_pP->ue_context.rrc_ue_id);
}
RB_GENERATE(rrc_nr_ue_tree_s, rrc_gNB_ue_context_s, entries, rrc_gNB_compare_ue_rnti_id);
void rrc_gNB_send_NGAP_UE_CONTEXT_RELEASE_REQ(const module_id_t gnb_mod_idP,
                                              const rrc_gNB_ue_context_t *const ue_context_pP,
                                              const ngap_cause_t causeP)
{
  AssertFatal(false, "not expected in this test\n");
}
void rrc_add_nsa_user(gNB_RRC_INST *rrc, x2ap_ENDC_sgnb_addition_req_t *m, sctp_assoc_t assoc_id)
{
  AssertFatal(false, "not expected in this test\n");
}
void rrc_remove_nsa_user_context(gNB_RRC_INST *rrc, rrc_gNB_ue_context_t *ue_context)
{
  AssertFatal(false, "not expected in this test\n");
}
byte_array_t do_SIB2_NR(const NR_SIB2_t *sib2)
{
  AssertFatal(false, "not expected in this test\n");
}
byte_array_t do_SIB3_NR(const NR_SIB3_t *sib3)
{
  AssertFatal(false, "not expected in this test\n");
}
byte_array_t do_SIB4_NR(NR_SIB4_t *sib4)
{
  AssertFatal(false, "not expected in this test\n");
}
uint8_t F1AP_get_next_transaction_identifier(instance_t mod_idP, instance_t cu_mod_idP)
{
  return 0;
}

static int num_acks = 0;
static void count_ack(sctp_assoc_t assoc_id, const f1ap_gnb_du_configuration_update_acknowledge_t *ack)
{
  num_acks++;
}

/** @brief Test that a gNB-DU Configuration Update modifying a cell the CU does
 * not know is ignored instead of crashing the CU */
static void test_modify_unknown_cell(void)
{
  gNB_RRC_INST rrc = {0};
  RB_INIT(&rrc.dus);
  RB_INIT(&rrc.cells);
  rrc.configuration.num_plmn = 1;
  rrc.configuration.plmn[0].mcc = 222;
  rrc.configuration.plmn[0].mnc = 1;
  rrc.mac_rrc.gnb_du_configuration_update_acknowledge = count_ack;
  gNB_RRC_INST *rrc_p = &rrc;
  RC.nrrrc = &rrc_p;

  nr_rrc_du_container_t *du = calloc_or_fail(1, sizeof(*du));
  du->assoc_id = ASSOC_ID_DU;
  du->gNB_DU_id = DU_ID;
  du->gNB_DU_name = strdup("DU");
  seq_arr_init(&du->cells, sizeof(nr_rrc_cell_container_t *));
  AssertFatal(rrc_add_du(&rrc, du) == NULL, "cannot add DU\n");

  nr_rrc_cell_container_t *cell = calloc_or_fail(1, sizeof(*cell));
  cell->info.cell_id = CELL_ID;
  cell->info.pci = PCI;
  cell->assoc_id = ASSOC_ID_DU;
  cell->info.mode = NR_MODE_TDD;
  cell->info.plmn.mcc = 222;
  cell->info.plmn.mnc = 1;
  cell->info.tac = 1;
  AssertFatal(rrc_add_cell(&rrc, cell) == NULL, "cannot add cell\n");
  AssertFatal(rrc_add_cell_to_du(&du->cells, cell) != NULL, "cannot add cell to DU\n");

  f1ap_gnb_du_configuration_update_t conf_up = {.transaction_id = 1, .num_cells_to_modify = 1};
  conf_up.cell_to_modify = calloc_or_fail(1, sizeof(*conf_up.cell_to_modify));
  conf_up.cell_to_modify[0].info.nr_cellid = CELL_ID;
  conf_up.cell_to_modify[0].info.nr_pci = PCI;
  conf_up.cell_to_modify[0].info.mode = F1AP_MODE_TDD;
  conf_up.cell_to_modify[0].info.plmn.mcc = 222;
  conf_up.cell_to_modify[0].info.plmn.mnc = 1;

  /* Sub-test 1: modifying a known cell is acknowledged */
  conf_up.cell_to_modify[0].old_nr_cellid = CELL_ID;
  rrc_gNB_process_f1_du_configuration_update(&conf_up, ASSOC_ID_DU);
  AssertFatal(num_acks == 1, "modifying a known cell should be acknowledged\n");

  /* Sub-test 2: modifying an unknown cell is ignored, and the known cell is untouched */
  conf_up.cell_to_modify[0].old_nr_cellid = CELL_ID_UNKNOWN;
  rrc_gNB_process_f1_du_configuration_update(&conf_up, ASSOC_ID_DU);
  AssertFatal(num_acks == 1, "modifying an unknown cell should not be acknowledged\n");
  AssertFatal(get_cell_by_cell_id(&rrc.cells, CELL_ID) == cell, "known cell should be untouched\n");

  free(conf_up.cell_to_modify);
  rrc_cleanup_du(&rrc, du);
  LOG_A(NR_RRC, "DU configuration update test passed\n");
}

int main()
{
  logInit();
  set_log(NR_RRC, OAILOG_INFO);
  test_modify_unknown_cell();
  return 0;
}
