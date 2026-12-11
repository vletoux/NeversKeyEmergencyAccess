#pragma once

// Resource identifiers for the C code. Written by hand: the resource editor
// does not touch this file. Each .rc file has its own symbol header, managed
// by the resource editor (one header per .rc, the editor locks it while the
// .rc is open):
//   resource_common.h   Common.rc (both applications); read-only symbols of
//                       NeversKeyEmergencyAccess.rc and NeversKeyEmergencyAccessVault.rc
//   resource_station.h  NeversKeyEmergencyAccess.rc (administrator workstation)
//   resource_vault.h    NeversKeyEmergencyAccessVault.rc (offline ceremony)
// Each editor counter starts in its own range (_APS_NEXT_* of each header):
// common controls 1020-1114, workstation 1900-1949, vault 1950-1999.

#include "resource_common.h"
#include "resource_station.h"
#include "resource_vault.h"

// controls created by the code, not in any dialog template
#define IDC_SUBTITLE        1003
#define IDC_VERSION         1004
#define IDC_INTRO           1115
#define IDC_CHECKLIST       1718
#define IDC_STEPS_LIST      1719
#define IDC_CHECK_FIRST     2000    // buttons of the check list, up to 2999

// the actions of the home pages (IDC_V_*, IDC_W_* in the editor headers) are
// numbered from here: their clicks go to the home page of each application
#define IDC_HOME_FIRST      3000
