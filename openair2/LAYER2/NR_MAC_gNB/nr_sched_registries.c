/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 *
 * Storage for the gNB scheduler-policy registries and their YAML lookup --
 * see header.  The full set of dispatch points is the NR_SCHED_HOOKS_LIST /
 * NR_SCHED_OBSERVERS_LIST macros in the header.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nr_sched_registries.h"
#include "common/config/config_userapi.h"
#include "common/utils/LOG/log.h"
#include "executables/softmodem-common.h"
#include "mac_proto.h"
#include "gNB_scheduler_dlsch_default_policies.h"
#include "gNB_scheduler_ulsch_default_policies.h"

#define NR_SCHED_HOOK_DEFINE(reg, fn_type, member, def_name) SCHED_REGISTRY_DEFINE(reg, fn_type);
NR_SCHED_HOOKS_LIST(NR_SCHED_HOOK_DEFINE)
#undef NR_SCHED_HOOK_DEFINE

#define NR_SCHED_OBSERVER_DEFINE(reg, fn_type, member) SCHED_REGISTRY_DEFINE(reg, fn_type);
NR_SCHED_OBSERVERS_LIST(NR_SCHED_OBSERVER_DEFINE)
#undef NR_SCHED_OBSERVER_DEFINE

static bool no_ul_candidate_request(gNB_MAC_INST *mac, const nr_ul_candidate_context_t *context)
{
  (void)mac;
  (void)context;
  return false;
}
SCHED_REGISTRY_ADD(ul_candidate_request, none, no_ul_candidate_request);

/* Built-in OAI policies.  Registered here, next to the storage, so that every
 * binary linking the registry also gets the defaults. */
SCHED_REGISTRY_ADD(dl_ri_pmi_select, default, nr_dl_ri_pmi_select_default);
SCHED_REGISTRY_ADD(dl_tda_select, default, nr_dl_tda_select_default);
SCHED_REGISTRY_ADD(dl_beam_select, default, nr_dl_beam_select_default);
SCHED_REGISTRY_ADD(dl_mcs_select, default, nr_dl_mcs_select_default);
SCHED_REGISTRY_ADD(dl_rb_alloc, proportional_fair, nr_dl_proportional_fair);
SCHED_REGISTRY_ADD(dl_lcid_alloc, default, nr_dl_lcid_alloc_default);
SCHED_REGISTRY_ADD(pre_processor_dl, default, nr_dlsch_preprocessor);
SCHED_REGISTRY_ADD(pre_processor_dl, phytest, nr_preprocessor_phytest);
SCHED_REGISTRY_ADD(ul_ri_tpmi_select, default, nr_ul_ri_tpmi_select_default);
SCHED_REGISTRY_ADD(ul_tda_select, default, nr_ul_tda_select_default);
SCHED_REGISTRY_ADD(ul_beam_select, default, nr_ul_beam_select_default);
SCHED_REGISTRY_ADD(ul_mcs_select, default, nr_ul_mcs_select_default);
SCHED_REGISTRY_ADD(ul_rb_alloc, proportional_fair, nr_ul_proportional_fair);
SCHED_REGISTRY_ADD(aperiodic_srs_trigger, default, nr_aperiodic_srs_trigger_default);
SCHED_REGISTRY_ADD(pre_processor_ul, default, nr_ulsch_preprocessor);
SCHED_REGISTRY_ADD(pre_processor_ul, phytest, nr_ul_preprocessor_phytest);

/* Fill buf with the comma-separated names of a registry, for error messages */
#define NR_SCHED_LIST_NAMES(reg, buf)                                          \
  do {                                                                         \
    const char *_names[32];                                                    \
    const int _n = reg##_list(_names, 32);                                     \
    size_t _off = 0;                                                           \
    buf[0] = 0;                                                                \
    for (int _k = 0; _k < _n && _off < sizeof(buf) - 1; _k++)                  \
      _off += snprintf(buf + _off, sizeof(buf) - _off, "%s%s", _k ? ", " : "", _names[_k]); \
  } while (0)

void nr_sched_configure_policies(gNB_MAC_INST *nrmac, const paramdef_t *params, int num_params)
{
  char names[512];

#define NR_SCHED_HOOK_LOOKUP(reg, fn_type, member, def_name)                          \
  do {                                                                                \
    const char *name = *gpd(params, num_params, #reg "_policy")->strptr;              \
    fn_type fn = reg##_lookup(name);                                                  \
    if (!fn) {                                                                        \
      NR_SCHED_LIST_NAMES(reg, names);                                                \
      AssertFatal(false, "%s policy '%s' not registered (registered: %s)\n", #reg, name ? name : "(null)", names); \
    }                                                                                 \
    nrmac->member = fn;                                                               \
    LOG_I(NR_MAC, "%s policy: %s\n", #reg, name);                                     \
  } while (0);
  NR_SCHED_HOOKS_LIST(NR_SCHED_HOOK_LOOKUP)
#undef NR_SCHED_HOOK_LOOKUP

  /* The "<reg>s" YAML field is a list of registered names, resolved in order
   * into the mac's observer array. */
#define NR_SCHED_OBSERVER_LOOKUP(reg, fn_type, member)                                \
  do {                                                                                \
    const paramdef_t *p = gpd(params, num_params, #reg "s");                          \
    AssertFatal(p->numelt <= NR_SCHED_MAX_OBSERVERS,                                  \
                "%ss: %d observers configured, maximum is %d\n",                      \
                #reg, p->numelt, NR_SCHED_MAX_OBSERVERS);                             \
    nrmac->n_##member = 0;                                                            \
    for (int i = 0; i < p->numelt; i++) {                                             \
      const char *name = p->strlistptr[i];                                            \
      fn_type fn = reg##_lookup(name);                                                \
      if (!fn) {                                                                      \
        NR_SCHED_LIST_NAMES(reg, names);                                              \
        AssertFatal(false, "%s observer '%s' not registered (registered: %s)\n", #reg, name ? name : "(null)", names); \
      }                                                                               \
      nrmac->member[nrmac->n_##member++] = fn;                                        \
      LOG_I(NR_MAC, "%s observer attached: %s\n", #reg, name);                        \
    }                                                                                 \
  } while (0);
  NR_SCHED_OBSERVERS_LIST(NR_SCHED_OBSERVER_LOOKUP)
#undef NR_SCHED_OBSERVER_LOOKUP

  const paramdef_t *sp = gpd(params, num_params, "sched_params");
  nrmac->n_sched_params = sp->numelt;
  nrmac->sched_params = sp->numelt > 0 ? calloc_or_fail(sp->numelt, sizeof(*nrmac->sched_params)) : NULL;
  for (int i = 0; i < sp->numelt; i++) {
    AssertFatal(strchr(sp->strlistptr[i], '='), "sched_params entry '%s' is not of the form key=value\n", sp->strlistptr[i]);
    nrmac->sched_params[i] = strdup(sp->strlistptr[i]);
    LOG_I(NR_MAC, "scheduler parameter: %s\n", nrmac->sched_params[i]);
  }

  if (get_softmodem_params()->phy_test) {
    nrmac->pre_processor_dl = pre_processor_dl_lookup("phytest");
    nrmac->pre_processor_ul = pre_processor_ul_lookup("phytest");
    AssertFatal(nrmac->pre_processor_dl && nrmac->pre_processor_ul, "phy_test: pre_processor_dl/ul 'phytest' not registered\n");
    LOG_I(NR_MAC, "phy_test: pre_processor_{dl,ul} forced to phytest\n");
  }
}

const char *nr_sched_param_str(const gNB_MAC_INST *nrmac, const char *key, const char *def)
{
  const size_t len = strlen(key);
  for (int i = 0; i < nrmac->n_sched_params; i++) {
    const char *p = nrmac->sched_params[i];
    if (strncmp(p, key, len) == 0 && p[len] == '=')
      return p + len + 1;
  }
  return def;
}

int nr_sched_param_int(const gNB_MAC_INST *nrmac, const char *key, int def)
{
  const char *v = nr_sched_param_str(nrmac, key, NULL);
  return v ? atoi(v) : def;
}

double nr_sched_param_double(const gNB_MAC_INST *nrmac, const char *key, double def)
{
  const char *v = nr_sched_param_str(nrmac, key, NULL);
  return v ? atof(v) : def;
}
