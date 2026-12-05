# Hook Manifest

Auto-generated from `Hooks::Init` (`aio/middleware/src/hooks.cpp`) and `aio/middleware/src/hooks.h`, and verified during CMake builds.

<!-- BEGIN GENERATED HOOK MANIFEST (aio/tools/generate_hook_manifest.py) -->

### Summary

- Sources: `aio/middleware/src/hooks.cpp` (`636cba5f5be3`), `aio/middleware/src/hooks.h` (`af84ed735e0b`)

| Metric | Count | Details |
|:---|:--:|:---|
| Registered descriptors | **261** | `Hooks::Init` `m_hooks.push_back` order |
| Header declarations | **261** | `hooks.h` `static HookDescriptor` |
| `RefreshHookList` entries | **261** | `Hooks::RefreshHookList` |
| `InstallAll` / `UninstallAll` calls | **261** / **261** | `Hooks::InstallAll` / `Hooks::UninstallAll` |
| Initial status | **260** / **1** | `Uninstalled` / `Disabled` |
| Handler forms | **217** / **33** / **11** | `naked` / `ordinary` / `external` (defined in another TU) |
| Install paths | **84** / **172** / **5** | unconditional checked / conditional / other |

- Registration sets (`Init`, `hooks.h`, `RefreshHookList`, `InstallAll`, `UninstallAll`): all match (`RefreshHookList` has different order starting at index 0 (`Init`: `s_hk_cln00`, `RefreshHookList`: `s_hk01`)).

### Hooks (261, in `Hooks::Init` order)

| # | Hook | Target (Symbol @ RVA) | Handler | Form | Description | Install | Source |
|--:|:---|:---|:---|:---|:---|:---|:---|
| 1 | `HK-CLN-00` | `FUN_007231e0 @ 0x003231E0` | `HK_CLN00_NakedStub` (L3669) | naked | FUN_007231e0 TOENode copy-ctor clone identity propagation | conditional | hooks.cpp:L17449 |
| 2 | `HK-01` | `FUN_005c93f0 @ 0x001C9408` | `HK01_NakedStub` (L3325) | naked | FUN_005c93f0 Token fallback branch hook (read ECX, write EAX, fallback to slot 1) | unknown | hooks.cpp:L17329 |
| 3 | `HK-02` | `FUN_005c9670 @ 0x001C97B1` | `HK02_NakedStub` (L3358) | naked | FUN_005c9670 Formation::Deserialize inline lookup hook | unknown | hooks.cpp:L17346 |
| 4 | `HK-03` | `FUN_00580670 @ 0x00180670` | `HK03_NakedStub` (L3391) | naked | FUN_00580670 Purchase availability validation hook (__thiscall, native pass-through) | unknown | hooks.cpp:L17364 |
| 5 | `HK-04` | `FUN_005826e0 @ 0x001826F6` | `HK04_NakedStub` (L3451) | naked | FUN_005826e0 TOE tree recursive expansion slot address resolver | checked (all_ok) | hooks.cpp:L17382 |
| 6 | `HK-05` | `FUN_00586030 @ 0x00186030` | `HK05_PurchaseCmdPump_Detour` (L3496) | ordinary | FUN_00586030 Purchase command pump hook (__thiscall) | checked (all_ok) | hooks.cpp:L17413 |
| 7 | `HK-05b` | `FUN_0057d720 @ 0x0017D7C8` | `HK05b_NakedStub` (L3615) | naked | FUN_0057d720 purchase instantiate read-block naked mid-hook (grok-4.6 form B') | checked (all_ok) | hooks.cpp:L17430 |
| 8 | `HK-06` | `FUN_00583640 @ 0x00183CDC` | `HK06_NakedStub` (L3705) | naked | FUN_00583640 acStack_28c stack write guard clamp (skip if EAX > 0x274) | checked (all_ok) | hooks.cpp:L17478 |
| 9 | `HK-11` | `FUN_007238c0 @ 0x00323CFF` | `HK11_NakedStub` (L3771) | naked | FUN_007238c0 entity spawn fid*0x180 read bypass (shadow fid>628 -> nation/category pair = 0, the native value) | conditional | hooks.cpp:L17496 |
| 10 | `HK-12a` | `FUN_00723560 @ 0x00323680` | `HK12a_NakedStub` (L3839) | naked | FUN_00723560 echelon read guard #1 (CMP 7) | checked (all_ok) | hooks.cpp:L17515 |
| 11 | `HK-12b` | `FUN_00723560 @ 0x003236C2` | `HK12b_NakedStub` (L3866) | naked | FUN_00723560 echelon read guard #2 (CMP 6) | checked (all_ok) | hooks.cpp:L17533 |
| 12 | `HK-12c` | `FUN_0057d460 @ 0x0017D4B3` | `HK12c_NakedStub` (L3893) | naked | FUN_0057d460 echelon read guard #1 (CMP 4) | checked (all_ok) | hooks.cpp:L17551 |
| 13 | `HK-12d` | `FUN_0057d460 @ 0x0017D4E5` | `HK12d_NakedStub` (L3920) | naked | FUN_0057d460 echelon read guard #2 (CMP 4) | checked (all_ok) | hooks.cpp:L17569 |
| 14 | `HK-12e` | `FUN_0057d950 @ 0x0017D980` | `HK12e_NakedStub` (L3947) | naked | FUN_0057d950 echelon read guard (CMP 4) | checked (all_ok) | hooks.cpp:L17587 |
| 15 | `HK-12f` | `FUN_0057d9f0 @ 0x0017DA2B` | `HK12f_NakedStub` (L3974) | naked | FUN_0057d9f0 echelon read guard (CMP 4) | checked (all_ok) | hooks.cpp:L17605 |
| 16 | `HK-12g` | `FUN_00727770 @ 0x00327780` | `HK12g_NakedStub` (L4009) | naked | FUN_00727770 purchased list find parent echelon guard | checked (all_ok) | hooks.cpp:L17623 |
| 17 | `HK-12h` | `FUN_0057d170 @ 0x0017D34C` | `HK12h_NakedStub` (L4040) | naked | FUN_0057d170 purchased list refresh/construct echelon guard | checked (all_ok) | hooks.cpp:L17641 |
| 18 | `HK-13` | `FUN_00583640 @ 0x00183E7B` | `HK13_NakedStub` (L5605) | naked | FUN_00583640 tail shadow formation purchase tree injection | checked (all_ok) | hooks.cpp:L17659 |
| 19 | `HK-14` | `FUN_0057a920 @ 0x0017A9A0` | `HK14_NakedStub` (L5659) | naked | FUN_0057a920 work table *0x15C read guard (skip for fid > 628) | checked (all_ok) | hooks.cpp:L17676 |
| 20 | `HK-14b` | `FUN_0057b480 @ 0x0017B4EE` | `HK14b_NakedStub` (L5697) | naked | FUN_0057b480 purchased list row render work table *0x15C read guard | checked (all_ok) | hooks.cpp:L17694 |
| 21 | `HK-15` | `FUN_00580670 @ 0x00180772` | `HK15_NakedStub` (L5730) | naked | FUN_00580670 fid*0x180 guard (native [ECX+0xC15CA8]/[+0xC15CAC] = row+0x178/+0x17C for shadow fid > 628) | checked (all_ok) | hooks.cpp:L17731 |
| 22 | `HK-16` | `FUN_007265d0 @ 0x003268E2` | `HK16_NakedStub` (L5772) | naked | FUN_007265d0 @0x007268E2 deployment echelon guard (CMP [EAX+0xC15B38], 0) | checked (all_ok) | hooks.cpp:L17751 |
| 23 | `HK-16a` | `FUN_0051f6f0 @ 0x001202D1` | `HK16a_NakedStub` (L5813) | naked | FUN_0051f6f0 @0x005202D1 purchased-node walk guard (MOV EAX, [EDI+0xC]; *0x180; CMP valid) | checked (all_ok) | hooks.cpp:L17777 |
| 24 | `HK-16b` | `FUN_00725140 @ 0x00325283` | `HK16b_NakedStub` (L5856) | naked | FUN_00725140 @0x00725283 root formation ratio guard (MOV ECX, [EAX+0xC15B50]) | checked (all_ok) | hooks.cpp:L17797 |
| 25 | `HK-16b-sub` | `FUN_00725140 @ 0x003252A8` | `HK16bSub_NakedStub` (L5893) | naked | FUN_00725140 @0x007252A8 formation ratio clamp guard (CMP [EAX+0xC15B50], 0) | checked (all_ok) | hooks.cpp:L17816 |
| 26 | `HK-16e` | `FUN_00725df0 @ 0x00325E74` | `HK16e_NakedStub` (L5938) | naked | FUN_00725df0 @0x00725E74 deployment slot address guard (ECX = fid*0x180 + 0xC15B30) | checked (all_ok) | hooks.cpp:L17835 |
| 27 | `HK-16h` | `FUN_007280e0 @ 0x003280F8` | `HK16h_NakedStub` (L5978) | naked | FUN_007280e0 @0x007280F8 formation token lookup guard (MOV EAX, [EAX+0xC15B34]) | checked (all_ok) | hooks.cpp:L17863 |
| 28 | `HK-16f` | `FUN_007ceff0 @ 0x003CEFF0` | `HK16f_NakedStub` (L6028) | naked | FUN_007ceff0 @0x007CEFF0 echelon comparator guard (std::sort predicate) | checked (all_ok) | hooks.cpp:L17882 |
| 29 | `HK-07a` | `FUN_00727a60 @ 0x00327ACA` | `HK07a_NakedStub` (L6083) | naked | FUN_00727a60 @0x00727ACA formation serialization token guard (MOV EBP, [EAX+0xC15B34]) | checked (all_ok) | hooks.cpp:L17900 |
| 30 | `HK-ED-5` | `FUN_0057a920 @ 0x0017AC5D` | `HK_ED5_NakedStub` (L12471) | naked | FUN_0057a920 @0x0057AC5D right-panel row nation name id redirect for AIO type-2 rows | conditional | hooks.cpp:L17921 |
| 31 | `HK-ED-6` | `FUN_00544180 @ 0x00144180` | `HK_ED6_NakedStub` (L12605) | naked | FUN_00544180 @0x00544180: scoped nation-button Image substitution for the frame's draw | checked (all_ok) | hooks.cpp:L17952 |
| 32 | `HK-ED-1b` | `FUN_00728160 @ 0x00328580` | `HKED1b_NakedStub` (L6187) | naked | FUN_00728160 @0x00728580 loaded type-2 formation child identity publish | checked (all_ok) | hooks.cpp:L17988 |
| 33 | `HK-16c` | `FUN_007cf020 @ 0x003CF2B2` | `HK16c_NakedStub` (L6211) | naked | FUN_007cf020 @0x007CF2B2 echelon guard (CMP [EAX+0xC15B38], 0x7) | checked (all_ok) | hooks.cpp:L18014 |
| 34 | `HK-16d` | `FUN_007cf990 @ 0x003CFD07` | `HK16d_NakedStub` (L6245) | naked | FUN_007cf990 @0x007CFD07 echelon guard (CMP [EAX+0xC15B38], 0x6) | checked (all_ok) | hooks.cpp:L18033 |
| 35 | `HK-17` | `FUN_0057a920 @ 0x0017B0B6` | `HK17_NakedStub` (L6392) | naked | FUN_0057a920 @0x0057B0B6 name lookup guard (CALL FUN_0072de70) | checked (all_ok) | hooks.cpp:L18052 |
| 36 | `HK-AI-01` | `FUN_006cce20 @ 0x002CCEBE` | `HK_AI01_NakedStub` (L6516) | naked | FUN_006cce20 @ 0x006CCEBE SoldierView split buttons echelon guard | checked (all_ok) | hooks.cpp:L18072 |
| 37 | `HK-AI-02` | `FUN_006d83d0 @ 0x002D83E4` | `HK_AI02_NakedStub` (L6552) | naked | FUN_006d83d0 @ 0x006D83E4 Squad C2 superior HQ echelon guard | checked (all_ok) | hooks.cpp:L18091 |
| 38 | `HK-AI-03` | `FUN_007126f0 @ 0x00312B36` | `HK_AI03_NakedStub` (L6586) | naked | FUN_007126f0 @ 0x00712B36 Team command modifier echelon guard | checked (all_ok) | hooks.cpp:L18111 |
| 39 | `HK-AI-04` | `FUN_00712e90 @ 0x00312ED8` | `HK_AI04_NakedStub` (L6621) | naked | FUN_00712e90 @ 0x00712ED8 Team superior HQ echelon guard | checked (all_ok) | hooks.cpp:L18131 |
| 40 | `HK-AI-05` | `FUN_007311e0 @ 0x003314A5` | `HK_AI05_NakedStub` (L6655) | naked | FUN_007311e0 @ 0x007314A5 UnitView main panel redraw echelon guard | checked (all_ok) | hooks.cpp:L18151 |
| 41 | `HK-AI-06` | `FUN_006d2360 @ 0x002D2502` | `HK_AI06_NakedStub` (L6702) | naked | FUN_006d2360 @ 0x006D2502 SpecialTeamView Reports name lookup guard | checked (all_ok) | hooks.cpp:L18171 |
| 42 | `HK-AI-07` | `FUN_007309a0 @ 0x00330A27` | `HK_AI07_NakedStub` (L6732) | naked | FUN_007309a0 @ 0x00730A27 UnitView C2 line Style 3 name lookup guard | checked (all_ok) | hooks.cpp:L18190 |
| 43 | `HK-PURCH-01` | `FUN_0057b660 @ 0x0017B7AF` | `HK_PURCH01_NakedStub` (L6433) | naked | FUN_0057b660 @0x0057B7AF purchase node name guard (MOV EAX, [ESI+4]) | checked (all_ok) | hooks.cpp:L18209 |
| 44 | `HK-PURCH-02` | `FUN_00724850 @ 0x003248EE` | `HK_PURCH02_NakedStub` (L6485) | naked | FUN_00724850 @0x007248EE recursive sub-unit read guard (ESI = fid*0x180 + 0xC15B54) | checked (all_ok) | hooks.cpp:L18228 |
| 45 | `HK-AI-08` | `FUN_007309a0 @ 0x00330A7F` | `HK_AI08_NakedStub` (L6762) | naked | FUN_007309a0 @ 0x00730A7F UnitView C2 line Style 4 abbreviation name lookup guard | checked (all_ok) | hooks.cpp:L18257 |
| 46 | `HK-AI-09` | `FUN_00730fa0 @ 0x00331025` | `HK_AI09_NakedStub` (L6792) | naked | FUN_00730fa0 @ 0x00731025 UnitView unit banner title name lookup guard | checked (all_ok) | hooks.cpp:L18276 |
| 47 | `HK-SAVE-01` | `FUN_005c9bb0 @ 0x001C9BEC` | `HK_SAVE01_NakedStub` (L6830) | naked | FUN_005c9bb0 @ 0x005C9BEC Formation save serialization token lookup guard | checked (all_ok) | hooks.cpp:L18295 |
| 48 | `HK-AI-10` | `FUN_005ca080 @ 0x001CA083` | `HK_AI10_NakedStub` (L6865) | naked | FUN_005ca080 @ 0x005CA083 Tactical AI formation format name guard | checked (all_ok) | hooks.cpp:L18314 |
| 49 | `HK-AI-11` | `FUN_005ca0c0 @ 0x001CA0C3` | `HK_AI11_NakedStub` (L6895) | naked | FUN_005ca0c0 @ 0x005CA0C3 C2 recursive command weight echelon guard | checked (all_ok) | hooks.cpp:L18333 |
| 50 | `HK-UI-01` | `FUN_005cbfd0 @ 0x001CC069` | `HK_UI01_NakedStub` (L6924) | naked | FUN_005cbfd0 @ 0x005CC069 In-game UI battle event unit name guard | checked (all_ok) | hooks.cpp:L18352 |
| 51 | `HK-UI-02` | `FUN_005cbfd0 @ 0x001CC0AC` | `HK_UI02_NakedStub` (L6954) | naked | FUN_005cbfd0 @ 0x005CC0AC In-game UI battle event parent unit name guard | checked (all_ok) | hooks.cpp:L18371 |
| 52 | `HK-WPN-03` | `FUN_006b5320 @ 0x002B55D0` | `HK_WPN03_NakedStub` (L6993) | naked | FUN_006b5320 @ 0x006B55D0 Weapon caliber compatibility loop bypass | unknown | hooks.cpp:L18390 |
| 53 | `HK-WPN-05` | `FUN_00766ce0 @ 0x00366CF6` | `HK_WPN05_NakedStub` (L7045) | naked | FUN_00766ce0 @ 0x00766CF6 Vehicle station availability descriptor lookup | checked (all_ok) | hooks.cpp:L18411 |
| 54 | `HK-WPN-13` | `FUN_005bb1e0 @ 0x001BB1E0` | `HK_WPN13_NakedStub` (L7102) | naked | FUN_005bb1e0 @ 0x005BB1E0 Heavy weapon name resolver (row + 0x178 -> shared name-view stem) | checked (all_ok) | hooks.cpp:L18437 |
| 55 | `HK-WPN-04` | `FUN_005bc190 @ 0x001BCDD0` | `HK_WPN04_NakedStub` (L7159) | naked | FUN_005bc190 @ 0x005BCDD0 Infantry ammo allocation & weight bypass | checked (all_ok) | hooks.cpp:L18456 |
| 56 | `HK-WPN-06` | `FUN_007608f0 @ 0x0036094A` | `HK_WPN06_NakedStub` (L7200) | naked | FUN_007608f0 @ 0x0076094A Vehicle firing logic branch dispatcher | checked (all_ok) | hooks.cpp:L18476 |
| 57 | `HK-WPN-12` | `FUN_006ceed0 @ 0x002CEFD0` | `HK_WPN12_NakedStub` (L7228) | naked | FUN_006ceed0 @ 0x006CEFD0 Vehicle HUD stats & ammo rendering hook | checked (all_ok) | hooks.cpp:L18501 |
| 58 | `HK-WPN-08` | `FUN_006c7580 @ 0x002C7611` | `HK_WPN08_NakedStub` (L7281) | naked | FUN_006c7580 @ 0x006C7611 Infantry weapon UI display name override | checked (all_ok) | hooks.cpp:L18519 |
| 59 | `HK-WPN-09` | `FUN_006c7580 @ 0x002C75E0` | `HK_WPN09_NakedStub` (L7309) | naked | FUN_006c7580 @ 0x006C75E0 Infantry blank weapon slot fallback | checked (all_ok) | hooks.cpp:L18537 |
| 60 | `HK-WPN-10` | `FUN_006cd770 @ 0x002CE324` | `HK_WPN10_NakedStub` (L7409) | naked | FUN_006cd770 @ 0x006CE324 Vehicle weapon name UI override | conditional | hooks.cpp:L18562 |
| 61 | `HK-WPN-11` | `FUN_006cd770 @ 0x002CE315` | `HK_WPN11_NakedStub` (L7469) | naked | FUN_006cd770 @ 0x006CE315 Vehicle weapon caliber string override | conditional | hooks.cpp:L18580 |
| 62 | `HK-WPN-14` | `FUN_005bea30 @ 0x001BEA5D` | `HK_WPN14_NakedStub` (L7507) | naked | FUN_005bea30 @ 0x005BEA5D Weapon factory 31-limit bypass | unknown | hooks.cpp:L18598 |
| 63 | `HK-VEH-09` | `FUN_00765080 @ 0x00365080` | `HK_VEH09_NakedStub` (L7570) | naked | FUN_00765080 @ 0x00765080 vehicle soft-stats/cost evaluator remap | checked (all_ok) | hooks.cpp:L18620 |
| 64 | `HK-DB-INVAL` | `FUN_007230A0 @ 0x003230A0` | `HK_DB_InvalStub` (L7634) | naked | FUN_007230A0 @ 0x007230A0 two-phase DbPrivatePoolState invalidation | conditional | hooks.cpp:L18638 |
| 65 | `HK-DB-DTOR-QB` | `FUN_00520F90 @ 0x0012106F` | `HK_DB_DtorQbStub` (L7651) | naked | FUN_00520F90 @ 0x0052106F QB purchase db destructor erase | conditional | hooks.cpp:L18653 |
| 66 | `HK-DB-DTOR-CTX` | `FUN_0051E9A0 @ 0x0011EA77` | `HK_DB_DtorCtxStub` (L7668) | naked | FUN_0051E9A0 @ 0x0051EA77 purchase context db destructor erase | conditional | hooks.cpp:L18667 |
| 67 | `HK-DB-DTOR-ROSTER` | `FUN_00581CE0 @ 0x00181E41` | `HK_DB_DtorRosterStub` (L7685) | naked | FUN_00581CE0 @ 0x00581E41 roster destructor erase (db = roster + 0x168) | conditional | hooks.cpp:L18681 |
| 68 | `HK-POOL-DISP-PICK` | `FUN_00581580 @ 0x00181608` | `HK_PoolDispPickStub` (L7727) | naked | FUN_00581580 @ 0x00581608 picker NativeGroupSlot* resolution for union rows >= 120 | conditional | hooks.cpp:L18695 |
| 69 | `HK-POOL-DISP-NAME` | `FUN_0057B940 @ 0x0017BA41` | `HK_PoolDispNameStub` (L7753) | naked | FUN_0057B940 @ 0x0057BA41 formatter NativeGroupSlot* resolution for union rows >= 120 | conditional | hooks.cpp:L18710 |
| 70 | `HK-POOL-SEL-GUARD` | `FUN_00723FD0 @ 0x00324006` | `HK_PoolSelGuardStub` (L7841) | naked | FUN_00723FD0 @ 0x00724006 selection admission and history<=255 guard | conditional | hooks.cpp:L18725 |
| 71 | `HK-POOL-SLOT` | `FUN_00723FD0 @ 0x00324082` | `HK_PoolSlotStub` (L7867) | naked | FUN_00723FD0 @ 0x00724082 fake group-index bridge for private union rows >= 120 | conditional | hooks.cpp:L18741 |
| 72 | `HK-POOL-RESEL-GUARD` | `FUN_00727450 @ 0x003274B0` | `HK_PoolReselGuardStub` (L7894) | naked | FUN_00727450 @ 0x007274B0 reselection admission and history<=255 guard before pop | conditional | hooks.cpp:L18756 |
| 73 | `HK-POOL-RESEL-SLOT` | `FUN_00727450 @ 0x003275AC` | `HK_PoolReselSlotStub` (L7922) | naked | FUN_00727450 @ 0x007275AC reselection candidate range bridge for union rows >= 120 | conditional | hooks.cpp:L18773 |
| 74 | `HK-POOL-SAVE-HIST` | `FUN_00727A60 @ 0x00327E72` | `HK_PoolSaveHistStub` (L8118) | naked | FUN_00727A60 @ 0x00727E72 save history length <= 255 guard (0xE0A10002 abort) | conditional | hooks.cpp:L18788 |
| 75 | `HK-POOL-LOAD-CUR` | `FUN_00728160 @ 0x0032858C` | `HK_PoolLoadCurStub` (L8136) | naked | FUN_00728160 @ 0x0072858C load current type-3 persistent pool token resolve or mark abort | conditional | hooks.cpp:L18803 |
| 76 | `HK-TEAM-LOAD-CUR` | `FUN_00728160 @ 0x00328563` | `HK_TeamLoadCurStub` (L8408) | naked | FUN_00728160 @ 0x00728563 load current type-6 crew_template/team token resolve or mark abort | conditional | hooks.cpp:L18819 |
| 77 | `HK-TEAM-LOAD-NAME` | `FUN_00728160 @ 0x003287D0` | `HK_TeamLoadNameStub` (L10081) | naked | FUN_00728160 @ 0x007287D0 restore type-6 Specialist Teams node+0x110 host label name index on load | conditional | hooks.cpp:L18835 |
| 78 | `HK-SQUAD-LOAD-CUR` | `FUN_00728160 @ 0x00328557` | `HK_SquadLoadCurStub` (L8427) | naked | FUN_00728160 @ 0x00728557 load current type-5 squad token resolve or mark abort | conditional | hooks.cpp:L18851 |
| 79 | `HK-VEH-LOAD-CUR` | `FUN_00728160 @ 0x0032859E` | `HK_VehLoadCurStub` (L8446) | naked | FUN_00728160 @ 0x0072859E load current type-4 vehicle token resolve or mark abort | conditional | hooks.cpp:L18867 |
| 80 | `HK-CREWT-LOAD-MISS` | `FUN_00728160 @ 0x003285DF` | `HK_CrewTemplateLoadMissStub` (L8465) | naked | FUN_00728160 @ 0x007285DF catch +0x18 crew_template token miss and mark load tx failed | conditional | hooks.cpp:L18883 |
| 81 | `HK-BTL-LOAD-SCOPE` | `FUN_00742a00 @ 0x00342AB8` | `HK_BtlLoadScopeStub` (L8480) | naked | FUN_00742a00 @ 0x00742AB8 battle load transaction boundary around FUN_0074ab40 | conditional | hooks.cpp:L18898 |
| 82 | `HK-MAP-FACADE` | `FUN_0074a880 @ 0x0034A880` | `HK_MapPreloadFacadeGate` (L9415) | ordinary | FUN_0074a880 @ 0x0074A880 pre-load .btt facade style capacity gate | conditional | hooks.cpp:L18914 |
| 83 | `HK-MAP-STREAM-GATE` | `FUN_0074ab40 @ 0x0034AB40` | `HK_MapStreamGate` (L9458) | ordinary | FUN_0074ab40 @ 0x0074AB40 battle/mission stream & runtime refusal gate | conditional | hooks.cpp:L18928 |
| 84 | `HK-MAP-PREVIEW-GATE` | `FUN_00576140 @ 0x00176140` | `HK_MapPreviewGate` (L9529) | ordinary | FUN_00576140 @ 0x00576140 scenario/battle preview non-clearing capability gate | conditional | hooks.cpp:L18942 |
| 85 | `HK-MAP-CAM-GATE` | `FUN_0054c5f0 @ 0x0014C5F0` | `HK_MapCamGate` (L9559) | ordinary | FUN_0054c5f0 @ 0x0054C5F0 campaign embedded mission stream capability audit | conditional | hooks.cpp:L18956 |
| 86 | `HK-MAP-BTS-WALL` | `FUN_00540620 @ 0x00140620` | `HK_MapBtsWallGate` (L9603) | ordinary | FUN_00540620 @ 0x00540620 Wall::Load raw facade style guard | conditional | hooks.cpp:L18970 |
| 87 | `HK-MAP-BTS-BLDG` | `FUN_0052fbd0 @ 0x0012FBD0` | `HK_MapBtsBldgGate` (L9627) | ordinary | FUN_0052fbd0 @ 0x0052FBD0 Building::Load roof_style capability guard | conditional | hooks.cpp:L18984 |
| 88 | `HK-MAP-BTS-BLDG-PRE` | `FUN_0052fbd0 @ 0x00130372` | `HK_MapBtsBldgPreStub` (L9725) | naked | FUN_0052fbd0 @ 0x00530372 pre-setup/pre-wall roof, version & indep gate | conditional | hooks.cpp:L18998 |
| 89 | `HK-MAP-BTS-AM` | `FUN_004fa690 @ 0x000FA690` | `HK_MapBtsAmGate` (L9745) | ordinary | FUN_004fa690 @ 0x004FA690 ActionMap::Load Wave 1 ground & Wave 2 foliage guard | conditional | hooks.cpp:L19015 |
| 90 | `HK-MAP-BTS-FLV-MISS` | `FUN_004fe300 @ 0x000FE40F` | `HK_MapBtsFlvMissStub` (L9806) | naked | FUN_004fe300 @ 0x004FE40F compact flavor table miss guard | conditional | hooks.cpp:L19029 |
| 91 | `HK-WALL-DAMAGE` | `FUN_00533d90 @ 0x00133D90` | `HK_WallDamage` (L8957) | ordinary | FUN_00533d90 @ 0x00533D90 building setup post-init wall pre-damage applicator (CMBS FUN_00536cb0 formula) | conditional | hooks.cpp:L19044 |
| 92 | `HK-INDEP-PACK` | `FUN_0059add0 @ 0x0019ADD0` | `HK_IndepPack` (L8977) | ordinary | FUN_0059add0 @ 0x0059ADD0 building descriptor packer independent ID forwarder | conditional | hooks.cpp:L19058 |
| 93 | `HK-INDEP-CTOR` | `FUN_0052eba0 @ 0x0012EBA0` | `HK_IndepCtor` (L9008) | ordinary | FUN_0052eba0 @ 0x0052EBA0 Building::ctor external independent ID registration | conditional | hooks.cpp:L19072 |
| 94 | `HK-INDEP-CTOR-SET` | `FUN_0052eba0 @ 0x0012EDB2` | `HK_IndepCtorSetStub` (L9037) | naked | FUN_0052eba0 @ 0x0052EDB2 Building+0x94 independent ID setter | conditional | hooks.cpp:L19086 |
| 95 | `HK-INDEP-CTOR-VAR` | `FUN_0052eba0 @ 0x0012EF93` | `HK_IndepCtorVarStub` (L9068) | naked | FUN_0052eba0 @ 0x0052EF93 Building::ctor independent building+0x144 variant resolver | conditional | hooks.cpp:L19101 |
| 96 | `HK-INDEP-LOAD-READ` | `FUN_0052fbd0 @ 0x0012FE15` | `HK_IndepLoadReadStub` (L9103) | naked | FUN_0052fbd0 @ 0x0052FE15 Building::Load stream read capture for version_i16 | conditional | hooks.cpp:L19117 |
| 97 | `HK-INDEP-LOAD-SET` | `FUN_0052fbd0 @ 0x0012FE1D` | `HK_IndepLoadSetStub` (L9187) | naked | FUN_0052fbd0 @ 0x0052FE1D Building::Load Building+0x94 independent ID restoration | conditional | hooks.cpp:L19131 |
| 98 | `HK-INDEP-SETUP` | `FUN_00530de0 @ 0x00130DE0` | `HK_IndepSetup` (L9201) | ordinary | FUN_00530de0 @ 0x00530DE0 independent building roof and floor submesh setup | conditional | hooks.cpp:L19146 |
| 99 | `HK-INDEP-WALL` | `FUN_00531fb0 @ 0x00131FB0` | `HK_IndepWall` (L9329) | ordinary | FUN_00531fb0 @ 0x00531FB0 independent building wall submesh & damage texture binder | conditional | hooks.cpp:L19160 |
| 100 | `HK-INDEP-XFORM` | `FUN_005345c0 @ 0x001345C0` | `HK_IndepXform` (L9366) | ordinary | FUN_005345c0 @ 0x005345C0 independent building full wall, roof, and floor level transform updater | conditional | hooks.cpp:L19174 |
| 101 | `HK-INDEP-DTOR` | `FUN_00530aa0 @ 0x00130AA0` | `HK_IndepDtor` (L9386) | ordinary | FUN_00530aa0 @ 0x00530AA0 Building::dtor external independent model cleanup | conditional | hooks.cpp:L19188 |
| 102 | `HK-SQ-BTL-MISS` | `FUN_007d2b50 @ 0x003D2C4F` | `HK_BtlSqMissStub` (L9995) | naked | FUN_007d2b50 @ 0x007D2C4F battle-load squad token miss detector | conditional | hooks.cpp:L19202 |
| 103 | `HK-CT-BTL-MISS` | `FUN_00704350 @ 0x003045BF` | `HK_BtlCtMissStub` (L10009) | naked | FUN_00704350 @ 0x007045BF battle-load crew_template token miss detector | conditional | hooks.cpp:L19217 |
| 104 | `HK-CD-BTL-MISS` | `FUN_0069f860 @ 0x0029FF63` | `HK_BtlCdMissStub` (L10023) | naked | FUN_0069f860 @ 0x0069FF63 battle-load crew_definition token miss detector | conditional | hooks.cpp:L19232 |
| 105 | `HK-APR-BTL-MISS` | `FUN_0069f860 @ 0x002A0113` | `HK_BtlAprMissStub` (L10037) | naked | FUN_0069f860 @ 0x006A0113 battle-load appearance key miss detector | conditional | hooks.cpp:L19247 |
| 106 | `HK-APR-BTL-CLAMP` | `FUN_0069f860 @ 0x002A012A` | `HK_BtlAprClampStub` (L10051) | naked | FUN_0069f860 @ 0x006A012A battle-load appearance clamped/out-of-range fallback detector | conditional | hooks.cpp:L19262 |
| 107 | `HK-VEH-BTL-MISS` | `FUN_00750450 @ 0x00350971` | `HK_BtlVehMissStub` (L10067) | naked | FUN_00750450 @ 0x00750971 battle-load vehicle token miss detector | conditional | hooks.cpp:L19277 |
| 108 | `HK-WORLD-DTOR-01` | `FUN_0079e0a0 @ 0x0039F51B` | `HK_WorldDtor01Stub` (L10511) | naked | FUN_0079e0a0 @ 0x0079F51B CombatWorld::~CombatWorld teardown runtime entity provenance reset | conditional | hooks.cpp:L19293 |
| 109 | `HK-ENT-ACTOR-DTOR` | `FUN_00504370 @ 0x0010437E` | `HK_EntActorDtorStub` (L10527) | naked | FUN_00504370 @ 0x0050437E Actor::~Actor shared base teardown for Team/Squad safety | conditional | hooks.cpp:L19308 |
| 110 | `HK-ENT-FORM-DTOR` | `FUN_005c95c0 @ 0x001C95CF` | `HK_EntFormDtorStub` (L10543) | naked | FUN_005c95c0 @ 0x005C95CF Formation::~Formation destructor cleanup gate | conditional | hooks.cpp:L19323 |
| 111 | `HK-ENT-FORM-CTOR` | `FUN_005c9420 @ 0x001C94D4` | `HK_EntFormCtorStub` (L10558) | naked | FUN_005c9420 @ 0x005C94D4 Formation::Formation deploy/ctor provenance publish | conditional | hooks.cpp:L19338 |
| 112 | `HK-ENT-FORM-LOAD` | `FUN_005c9670 @ 0x001C97B6` | `HK_EntFormLoadStub` (L10574) | naked | FUN_005c9670 @ 0x005C97B6 Formation::Load save provenance publish | conditional | hooks.cpp:L19353 |
| 113 | `HK-ENT-VEH-DTOR` | `FUN_00754250 @ 0x00354250` | `HK_EntVehDtorStub` (L10590) | naked | FUN_00754250 @ 0x00754250 Vehicle::~Vehicle destructor cleanup gate | conditional | hooks.cpp:L19368 |
| 114 | `HK-ENT-VEH-CTOR` | `FUN_0074f4c0 @ 0x0034F52C` | `HK_EntVehCtorStub` (L10608) | naked | FUN_0074f4c0 @ 0x0074F52C Vehicle::Vehicle deploy/ctor provenance publish | conditional | hooks.cpp:L19383 |
| 115 | `HK-ENT-VEH-LOAD` | `FUN_00750450 @ 0x0035097C` | `HK_EntVehLoadStub` (L10623) | naked | FUN_00750450 @ 0x0075097C Vehicle::Load save provenance publish | conditional | hooks.cpp:L19398 |
| 116 | `HK-ENT-TEAM-DTOR` | `FUN_00703b00 @ 0x00303B00` | `HK_EntTeamDtorStub` (L10638) | naked | FUN_00703b00 @ 0x00703B00 Team::~Team destructor cleanup gate | conditional | hooks.cpp:L19413 |
| 117 | `HK-ENT-TEAM-CTOR` | `FUN_00703110 @ 0x003031C4` | `HK_EntTeamCtorStub` (L10655) | naked | FUN_00703110 @ 0x007031C4 Team::Team deploy/ctor provenance publish | conditional | hooks.cpp:L19428 |
| 118 | `HK-ENT-TEAM-LOAD` | `FUN_00704350 @ 0x003045C4` | `HK_EntTeamLoadStub` (L10670) | naked | FUN_00704350 @ 0x007045C4 Team::Load save provenance publish | conditional | hooks.cpp:L19443 |
| 119 | `HK-ENT-SOL-DTOR` | `FUN_0069f460 @ 0x0029F460` | `HK_EntSolDtorStub` (L10685) | naked | FUN_0069f460 @ 0x0069F460 Soldier::~Soldier destructor cleanup gate | conditional | hooks.cpp:L19458 |
| 120 | `HK-ENT-SOL-CTOR` | `FUN_0069e780 @ 0x0029E7CC` | `HK_EntSolCtorStub` (L10702) | naked | FUN_0069e780 @ 0x0069E7CC Soldier::Soldier pre-consumer provenance publish | conditional | hooks.cpp:L19473 |
| 121 | `HK-ENT-SOL-LOAD` | `FUN_0069f860 @ 0x002A0970` | `HK_EntSolLoadStub` (L10718) | naked | FUN_0069f860 @ 0x006A0970 Soldier::Load pre-consumer provenance restore (preserves +0x35C name) | conditional | hooks.cpp:L19488 |
| 122 | `HK-ENT-SOL-LOAD-TEAM` | `FUN_006a1380 @ 0x002A142C` | `HK_EntSolLoadTeamStub` (L10732) | naked | FUN_006a1380 @ 0x006A142C Soldier::ResolveLoadedPointers Team* (+0x388) association restore | conditional | hooks.cpp:L19503 |
| 123 | `HK-ENT-SOL-REBIND` | `FUN_006b3b20 @ 0x002B3B20` | `HK_EntSolRebindStub` (L10747) | naked | FUN_006b3b20 @ 0x006B3B20 Soldier::SetTeam (+0x388) team provenance rebind | conditional | hooks.cpp:L19518 |
| 124 | `HK-ENT-SQUAD-DTOR` | `FUN_006d5010 @ 0x002D5010` | `HK_EntSquadDtorStub` (L10764) | naked | FUN_006d5010 @ 0x006D5010 Squad::~Squad destructor cleanup gate | conditional | hooks.cpp:L19533 |
| 125 | `HK-ENT-SQUAD-CTOR` | `FUN_006d4d00 @ 0x002D4D8A` | `HK_EntSquadCtorStub` (L10780) | naked | FUN_006d4d00 @ 0x006D4D8A Squad::Squad deploy/ctor provenance publish | conditional | hooks.cpp:L19548 |
| 126 | `HK-ENT-SQUAD-LOAD` | `FUN_007d2b50 @ 0x003D2C54` | `HK_EntSquadLoadStub` (L10795) | naked | FUN_007d2b50 @ 0x007D2C54 Squad::Load save provenance publish | conditional | hooks.cpp:L19563 |
| 127 | `HK-UNITVIEW-DTOR` | `FUN_00730380 @ 0x00330380` | `HK_UnitViewDtorStub` (L11484) | naked | FUN_00730380 @ 0x00730380 UnitView::~UnitView single-owner texture cache teardown | conditional | hooks.cpp:L19578 |
| 128 | `HK-UV-PORTRAIT` | `FUN_007311e0 @ 0x00331595` | `HK_UVPortraitStub` (L11503) | naked | FUN_007311e0 @ 0x00731595 UnitView::Render portrait routing | conditional | hooks.cpp:L19593 |
| 129 | `HK-UV-RANK` | `FUN_007311e0 @ 0x003315CD` | `HK_UVRankStub` (L11532) | naked | FUN_007311e0 @ 0x007315CD UnitView::Render rank icon routing | conditional | hooks.cpp:L19609 |
| 130 | `HK-UV-BRANCH` | `FUN_007311e0 @ 0x00331600` | `HK_UVBranchStub` (L11560) | naked | FUN_007311e0 @ 0x00731600 UnitView::Render branch icon routing | conditional | hooks.cpp:L19625 |
| 131 | `HK-SOL-NAME-NATION` | `FUN_006b7a90 @ 0x002B7AF8` | `HK_SolNameNationStub` (L11588) | naked | FUN_006b7a90 @ 0x006B7AF8 Soldier name language routing | conditional | hooks.cpp:L19641 |
| 132 | `HK-SOL-SKIN-PREFIX` | `FUN_006a0a90 @ 0x002A0F97` | `HK_SolSkinPrefixStub` (L11613) | naked | FUN_006a0a90 @ 0x006A0F97 Soldier skin prefix routing | conditional | hooks.cpp:L19657 |
| 133 | `HK-SOL-SKIN-TAG` | `FUN_006a0a90 @ 0x002A125C` | `HK_SolSkinTagStub` (L11638) | naked | FUN_006a0a90 @ 0x006A125C Soldier skin mod-tag isolation | conditional | hooks.cpp:L19673 |
| 134 | `HK-VOICE-01` | `FUN_006c5270 @ 0x002C530E` | `HK_Voice01Stub` (external) | external | FUN_006c5270 @ 0x006C530E Step 4 voice base routing (EDI) | conditional | hooks.cpp:L19688 |
| 135 | `HK-VOICE-02` | `FUN_006bce00 @ 0x002BCE79` | `HK_Voice02Stub` (external) | external | FUN_006bce00 @ 0x006BCE79 Step 4 voice base routing (EBP) | conditional | hooks.cpp:L19704 |
| 136 | `HK-VOICE-03` | `FUN_007abdb0 @ 0x003ABF97` | `HK_Voice03Stub` (external) | external | FUN_007abdb0 @ 0x007ABF97 Step 4 voice base routing (EBX) | conditional | hooks.cpp:L19720 |
| 137 | `HK-VOICE-04` | `FUN_006b8820 @ 0x002B89AF` | `HK_Voice04Stub` (external) | external | FUN_006b8820 @ 0x006B89AF Step 4 voice base routing (EBX) | conditional | hooks.cpp:L19736 |
| 138 | `HK-VOICE-05` | `FUN_006e10c0 @ 0x002E11DA` | `HK_Voice05Stub` (external) | external | FUN_006e10c0 @ 0x006E11DA Step 4 voice base routing (EDX) | conditional | hooks.cpp:L19752 |
| 139 | `HK-VOICE-06` | `FUN_006e5db0 @ 0x002E69BD` | `HK_Voice06Stub` (external) | external | FUN_006e5db0 @ 0x006E69BD Step 4 voice base routing (EDX) | conditional | hooks.cpp:L19768 |
| 140 | `HK-VOICE-07` | `FUN_006a4640 @ 0x002A582F` | `HK_Voice07Stub` (external) | external | FUN_006a4640 @ 0x006A582F Step 4 voice base routing (EDX) | conditional | hooks.cpp:L19784 |
| 141 | `HK-VOICE-08` | `FUN_006a4640 @ 0x002A58D0` | `HK_Voice08Stub` (external) | external | FUN_006a4640 @ 0x006A58D0 Step 4 voice base routing (EBX) | conditional | hooks.cpp:L19800 |
| 142 | `HK-VOICE-09` | `FUN_007a4260 @ 0x003A4368` | `HK_Voice09Stub` (external) | external | FUN_007a4260 @ 0x007A4368 Step 4 voice base routing (EDX) | conditional | hooks.cpp:L19816 |
| 143 | `HK-VOICE-10` | `FUN_007a4260 @ 0x003A441A` | `HK_Voice10Stub` (external) | external | FUN_007a4260 @ 0x007A441A Step 4 voice base routing (EDX) | conditional | hooks.cpp:L19832 |
| 144 | `HK-VOICE-11` | `FUN_0062b7f0 @ 0x0022BCC0` | `HK_Voice11Stub` (external) | external | FUN_0062b7f0 @ 0x0062BCC0 Step 4 voice base routing (EDX) | conditional | hooks.cpp:L19848 |
| 145 | `HK-VOICE-12` | `FUN_0050e090 @ 0x0010E0C0` | `HK_Voice12Stub` (L11722) | naked | FUN_0050e090 @ 0x0050E0C0 Step 4 voice base routing (EAX==8 EDX) | conditional | hooks.cpp:L19864 |
| 146 | `HK-VOICE-SUP-01` | `FUN_006e1500 @ 0x002E1500` | `HK_VoiceSup01Wrapper` (L11405) | ordinary | FUN_006e1500 @ 0x006E1500 Artillery speaking context (fire mission received) | conditional | hooks.cpp:L19881 |
| 147 | `HK-VOICE-SUP-02` | `FUN_006e10c0 @ 0x002E10C0` | `HK_VoiceSup02Wrapper` (L11412) | ordinary | FUN_006e10c0 @ 0x006E10C0 Artillery speaking context (shot/splash/FFE) | conditional | hooks.cpp:L19895 |
| 148 | `HK-VOICE-SUP-03` | `FUN_006e2100 @ 0x002E2100` | `HK_VoiceSup03Wrapper` (L11419) | ordinary | FUN_006e2100 @ 0x006E2100 Artillery speaking context (adjust/roger/FFE) | conditional | hooks.cpp:L19909 |
| 149 | `HK-VOICE-SUP-04` | `FUN_006e5a80 @ 0x002E5A80` | `HK_VoiceSup04Wrapper` (L11426) | ordinary | FUN_006e5a80 @ 0x006E5A80 Artillery speaking context (end of mission) | conditional | hooks.cpp:L19923 |
| 150 | `HK-VOICE-SUP-05` | `FUN_006e8f00 @ 0x002E8F00` | `HK_VoiceSup05Wrapper` (L11433) | ordinary | FUN_006e8f00 @ 0x006E8F00 AirSupport speaking context (egressing) | conditional | hooks.cpp:L19937 |
| 151 | `HK-VOICE-SUP-06` | `FUN_006e8fa0 @ 0x002E8FA0` | `HK_VoiceSup06Wrapper` (L11440) | ordinary | FUN_006e8fa0 @ 0x006E8FA0 AirSupport speaking context (enroute) | conditional | hooks.cpp:L19951 |
| 152 | `HK-VOICE-SUP-07` | `FUN_006e9200 @ 0x002E9200` | `HK_VoiceSup07Wrapper` (L11447) | ordinary | FUN_006e9200 @ 0x006E9200 AirSupport speaking context (attack update) | conditional | hooks.cpp:L19965 |
| 153 | `HK-POOL-LOAD-HISTMISS` | `FUN_00728160 @ 0x00328795` | `HK_PoolLoadHistMissStub` (L10105) | naked | FUN_00728160 @ 0x00728795 load unknown pool history token -> abort root transaction | conditional | hooks.cpp:L19979 |
| 154 | `HK-POOL-LOAD-ROOT-START` | `FUN_0057DF00 @ 0x0017DF09` | `HK_PoolLoadRootStartStub` (L10125) | naked | FUN_0057DF00 @ 0x0057DF09 begin load root transaction scope | conditional | hooks.cpp:L19995 |
| 155 | `HK-POOL-LOAD-ABORT-ROOT` | `FUN_0057DF00 @ 0x0017E02E` | `HK_PoolLoadAbortRootStub` (L10137) | naked | FUN_0057DF00 @ 0x0057E02E abort & destroy half-built root on unknown pool token | conditional | hooks.cpp:L20010 |
| 156 | `HK-POOL-LOAD-TX-RESET` | `FUN_0057DF00 @ 0x0017E04A` | `HK_PoolLoadTxResetStub` (L10163) | naked | FUN_0057DF00 @ 0x0057E04A end load root transaction scope | conditional | hooks.cpp:L20026 |
| 157 | `HK-POOL-LOAD-CHILD-START` | `FUN_00728A30 @ 0x00328B1B` | `HK_PoolLoadChildStartStub` (L10175) | naked | FUN_00728A30 @ 0x00728B1B begin load child transaction scope | conditional | hooks.cpp:L20041 |
| 158 | `HK-POOL-LOAD-ABORT-CHILD` | `FUN_00728A30 @ 0x00328C3A` | `HK_PoolLoadAbortChildStub` (L10187) | naked | FUN_00728A30 @ 0x00728C3A abort & destroy half-built child on unknown pool token | conditional | hooks.cpp:L20056 |
| 159 | `HK-POOL-LOAD-CHILD-TX-RESET` | `FUN_00728A30 @ 0x00328C56` | `HK_PoolLoadChildTxResetStub` (L10213) | naked | FUN_00728A30 @ 0x00728C56 end load child transaction scope and propagate failure | conditional | hooks.cpp:L20072 |
| 160 | `HK-POOL-LOAD-HISTTAIL-SKIP` | `FUN_00728160 @ 0x00328866` | `HK_PoolLoadHistTailSkipStub` (L10364) | naked | FUN_00728160 @ 0x00728866 bypass pool-history-tail candidate reverse lookup for rejected nodes | conditional | hooks.cpp:L20098 |
| 161 | `HK-POOL-LOAD-ROOT-DISCARD` | `FUN_0057DE20 @ 0x0017DF18` | `HK_PoolLoadRootDiscardStub` (L10242) | naked | FUN_0057DE20 @ 0x0057DF18 discard rejected root before FUN_00725DF0 qualification | conditional | hooks.cpp:L20121 |
| 162 | `HK-POOL-LOAD-CHILD-DISCARD` | `FUN_00728A30 @ 0x00328B2A` | `HK_PoolLoadChildDiscardStub` (L10278) | naked | FUN_00728A30 @ 0x00728B2A discard rejected child before FUN_00725DF0 qualification | conditional | hooks.cpp:L20144 |
| 163 | `HK-POOL-LOAD-SEMANTIC-SKIP` | `FUN_00728160 @ 0x00328939` | `HK_PoolLoadSemanticSkipStub` (L10318) | naked | FUN_00728160 @ 0x00728939 skip pool-era name/ID-map/global-counter block for rejected nodes | conditional | hooks.cpp:L20167 |
| 164 | `HK-POOL-08A` | `FUN_005826E0 @ 0x0018287B` | `HK_POOL08A_NakedStub` (L12129) | naked | FUN_005826E0 @0x0058287B type-2 sub-unit 0x180 row read (EAX = fid*0x180) | conditional | hooks.cpp:L20193 |
| 165 | `HK-POOL-08B` | `FUN_005826E0 @ 0x00182A77` | `HK_POOL08B_NakedStub` (L12141) | naked | FUN_005826E0 @0x00582A77 tag3 chain-end type-2 0x180 row read (EAX = child_token*0x180) | conditional | hooks.cpp:L20218 |
| 166 | `HK-POOL-04` | `FUN_00723E50 @ 0x00323E50` | `HK_POOL04_NakedStub` (L11928) | naked | FUN_00723E50 @0x00723E50 sub-formation lookup bridge (per-db published/hidden candidate tree, db=ECX, nation=EDX, category=[esp+4], formation_id=[esp+8]) | conditional | hooks.cpp:L20242 |
| 167 | `HK-POOL-05A` | `FUN_005CA2C0 @ 0x001CA39A` | `HK_POOL05A_NakedStub` (L12025) | naked | FUN_005CA2C0 @0x005CA39A type-2 availability formation row base (shadow virtual slot -> raw record) | conditional | hooks.cpp:L20276 |
| 168 | `HK-POOL-05B` | `FUN_005CA2C0 @ 0x001CA3B3` | `HK_POOL05B_NakedStub` (L12037) | naked | FUN_005CA2C0 @0x005CA3B3 type-2 availability 17-sub-unit walk base (shadow virtual slot -> raw record+0x30) | conditional | hooks.cpp:L20300 |
| 169 | `HK-POOL-07` | `FUN_005CA2C0 @ 0x001CA2C0` | `HK_POOL07_NakedStub` (L12223) | naked | FUN_005CA2C0 @ 0x005CA2C0 unregistered shadow availability row guard (answered with 0) | conditional | hooks.cpp:L20327 |
| 170 | `HK-CC-01` | `FUN_006b5320 @ 0x002B55C6` | `HK_CC01_NakedStub` (L12305) | naked | FUN_006b5320 @ 0x006B55C6 inventory aggregation D40 class read (row use -> 0x6B55D5, zero/over-bound -> 0x6B563A) | conditional | hooks.cpp:L20355 |
| 171 | `HK-CC-02` | `FUN_006b5680 @ 0x002B5909` | `HK_CC02_NakedStub` (L12324) | naked | FUN_006b5680 @ 0x006B5909 weapon parameter D40 class read (row use -> 0x6B592C, zero -> 0x6B5988, over-bound -> 0x6B592C with class 0) | conditional | hooks.cpp:L20379 |
| 172 | `HK-CC-03` | `FUN_006338b0 @ 0x002339EB` | `HK_CC03_NakedStub` (L12343) | naked | FUN_006338b0 @ 0x006339EB availability D40 class read (row use -> 0x6339FA, zero/over-bound -> 0x633A15) | conditional | hooks.cpp:L20406 |
| 173 | `HK-CC-04` | `FUN_00633c60 @ 0x00233D7B` | `HK_CC04_NakedStub` (L12362) | naked | FUN_00633c60 @ 0x00633D7B availability D40 class read (row use -> 0x633D8A, zero/over-bound -> 0x633DA1) | conditional | hooks.cpp:L20428 |
| 174 | `HK-PNM-00` | `FUN_0057BA90 @ 0x0017BB85` | `HK_PNM00_NakedStub` (L12420) | naked | FUN_0057BA90 @0x0057BB85 type-3 purchase-tree name call rerouted to per-db B17 preview / pool display name | conditional | hooks.cpp:L20453 |
| 175 | `HK-VEH-10` | `FUN_005832E0 @ 0x00183565` | `HK_VEH10_NakedStub` (L12777) | naked | FUN_005832E0 @0x00583565 type-4 variant option append recorded in the purchase trace ring | conditional | hooks.cpp:L20480 |
| 176 | `HK-PCU-00` | `FUN_00725df0 @ 0x00325EA6` | `HK_PCU00_NakedStub` (L12826) | naked | FUN_00725df0 @0x00725EA6 late crew-template union row lowering before FUN_00702D90 | conditional | hooks.cpp:L20524 |
| 177 | `HK-CREW-01` | `FUN_007265d0 @ 0x00326AD1` | `HK_CREW01_NakedStub` (L12920) | naked | FUN_007265d0 @0x00726AD1 type-4 deploy crew row lowered from the same registry as HK-PCU-00 | conditional | hooks.cpp:L20556 |
| 178 | `HK-PCU-01` | `FUN_00725910 @ 0x00325B1E` | `HK_PCU01_NakedStub` (L12973) | naked | FUN_00725910 @0x00725B1E late crew-template row for the +0x88-gated type-4 child | conditional | hooks.cpp:L20592 |
| 179 | `HK-CREW-02` | `FUN_00725140 @ 0x00325458` | `HK_CREW02_NakedStub` (L13019) | naked | FUN_00725140 @0x00725458 crew row push lowered from the same registry as HK-PCU-00 | conditional | hooks.cpp:L20624 |
| 180 | `HK-CREWT-01` | `FUN_00727a60 @ 0x00327D28` | `HK_CREWT01_NakedStub` (L13084) | naked | FUN_00727a60 @0x00727D28 save-side crew-template row lowering (exact node key) | conditional | hooks.cpp:L20659 |
| 181 | `HK-CREWT-02` | `FUN_00728160 @ 0x003285C3` | `HK_CREWT02_NakedStub` (L13224) | naked | FUN_00728160 @0x007285C3 load/deserialize-side crew-template stream token resolve (exact node key) | conditional | hooks.cpp:L20693 |
| 182 | `HK-APR-01` | `FUN_0069d470 @ 0x0029D49F` | `HK_APR01_NakedStub` (L14818) | naked | FUN_0069d470 @0x0069D49F private appearance profile result code -> appearance union row | conditional | hooks.cpp:L20728 |
| 183 | `HK-WPN-15A` | `FUN_006a2c10 @ 0x002A2D68` | `HK_WPN15A_NakedStub` (L13396) | naked | FUN_006a2c10 @ 0x006A2D68 Single soldier light weapon ctor hook | conditional | hooks.cpp:L20766 |
| 184 | `HK-WPN-15B` | `FUN_006a2c10 @ 0x002A2CE0` | `HK_WPN15B_NakedStub` (L13444) | naked | FUN_006a2c10 @ 0x006A2CE0 Single soldier support weapon ctor hook | conditional | hooks.cpp:L20790 |
| 185 | `HK-WPN-15C` (disabled) | `FUN_006b5000 @ 0x002B517B` | `HK_WPN15C_NakedStub` (L13478) | naked | FUN_006b5000 @ 0x006B517B Formation weapon slot 1 allocation hook | conditional | hooks.cpp:L20810 |
| 186 | `HK-WPN-15D` | `FUN_006b5000 @ 0x002B51D3` | `HK_WPN15D_NakedStub` (L13512) | naked | FUN_006b5000 @ 0x006B51D3 Formation weapon slot 2 allocation hook | conditional | hooks.cpp:L20830 |
| 187 | `HK-PRD-00` | `FUN_005be870 @ 0x001BE870` | `HK_PRD00_NakedStub` (L14263) | naked | FUN_005be870 @ 0x005BE870 private primary tag entry resolver | conditional | hooks.cpp:L20860 |
| 188 | `HK-PRD-01` | `FUN_005be870 @ 0x001BE8CA` | `HK_PRD01_NakedStub` (L14307) | naked | FUN_005be870 @ 0x005BE8CA private primary selector resolver (alias-layer exit) | conditional | hooks.cpp:L20876 |
| 189 | `HK-PRD-02` | `FUN_005be870 @ 0x001BE918` | `HK_PRD02_NakedStub` (L14340) | naked | FUN_005be870 @ 0x005BE918 HeavyGun branch continuation (private primary row store) | conditional | hooks.cpp:L20894 |
| 190 | `HK-PRD-03` | `FUN_005be870 @ 0x001BEA17` | `HK_PRD03_NakedStub` (L14362) | naked | FUN_005be870 @ 0x005BEA17 generic Gun branch continuation (private primary row store) | conditional | hooks.cpp:L20909 |
| 191 | `HK-PRD-04` | `FUN_005b6f60 @ 0x001B7088` | `HK_PRD04_NakedStub` (L14409) | naked | FUN_005b6f60 @ 0x005B7088 base Gun ctor identity override (PRD-04) | conditional | hooks.cpp:L20926 |
| 192 | `HK-GUN-02` | `FUN_005b1560 @ 0x001B172E` | `HK_GUN02_NakedStub` (L14511) | naked | FUN_005b1560 @ 0x005B172E case-2 base Gun construction row/class guard (HK-GUN-02) | conditional | hooks.cpp:L20961 |
| 193 | `HK-PRD-05` | `FUN_005B6980 @ 0x001B6980` | `HK_PRD05_NakedStub` (L14667) | naked | FUN_005B6980 @ 0x005B6980 D38/D40 private primary selector resolver (tag -> private leaf id; direct-row call site keeps the physical row) | conditional | hooks.cpp:L20996 |
| 194 | `HK-PRD-05U` | `FUN_0069E4D0 @ 0x0029E698` | `HK_PRD05U_NakedStub` (L14758) | naked | FUN_0069E4D0 @ 0x0069E698 selector-domain hand-off to FUN_0069E780 arg7 (physical row -> original private primary selector tag) | conditional | hooks.cpp:L21042 |
| 195 | `HK-POOL-05R-N` | `FUN_00580950 @ 0x00180B91` | `HK_POOL05R_NameStub` (L11802) | naked | FUN_00580950 @ 0x00580B91 p0 row name using per-db Pool Union B17 preview / declared name | conditional | hooks.cpp:L21091 |
| 196 | `HK-TOE-01` | `FUN_0056EB20 @ 0x0016EB2A` | `HK_TOE01_NodeStub` (L11842) | naked | FUN_0056EB20 @ 0x0056EB2A TOENode deleting destructor: drop this module's address identity before the native body frees the node | conditional | hooks.cpp:L21121 |
| 197 | `HK-PRD-06` | `FUN_006B5230 @ 0x002B5230` | `HK_PRD06_NakedStub` (L14894) | naked | FUN_006B5230 @ 0x006B5230 private primary availability selector -> physical row | conditional | hooks.cpp:L21156 |
| 198 | `HK-PRD-07A` | `FUN_006338b0 @ 0x00233925` | `HK_PRD07A_NakedStub` (L14985) | naked | FUN_006338b0 @ 0x00633925 D38 +0x00 private primary gate (accepts a prepared tag) | conditional | hooks.cpp:L21185 |
| 199 | `HK-PRD-07B` | `FUN_00633c60 @ 0x00233CB9` | `HK_PRD07B_NakedStub` (L15009) | naked | FUN_00633c60 @ 0x00633CB9 D38 +0x00 private primary gate (accepts a prepared tag) | conditional | hooks.cpp:L21205 |
| 200 | `HK-PRD-08` | `FUN_0069e2b0 @ 0x0029E2B0` | `HK_PRD08_NakedStub` (L15139) | naked | FUN_0069e2b0 @ 0x0069E2B0 D38 private primary selector on the crew weapon-set list consumer | conditional | hooks.cpp:L21235 |
| 201 | `HK-PRD-09` | `FUN_00765080 @ 0x003657F0` | `HK_PRD09_NakedStub` (L15286) | naked | FUN_00765080 @ 0x007657F0 case 1 entry: station descriptor class-1 +0x12 private primary reference (ECX, row consumer FUN_005b9a60) | conditional | hooks.cpp:L21272 |
| 202 | `HK-PRD-10` | `FUN_00765080 @ 0x00365B35` | `HK_PRD10_NakedStub` (L15302) | naked | FUN_00765080 @ 0x00765B35 case 2 entry: station descriptor +0x12 (ECX, class-row consumer FUN_005bc190) | conditional | hooks.cpp:L21297 |
| 203 | `HK-PRD-11` | `FUN_00765080 @ 0x00365CE5` | `HK_PRD11_NakedStub` (L15318) | naked | FUN_00765080 @ 0x00765CE5 case 3 entry: station descriptor +0x12 (ECX, consumer FUN_005be250) | conditional | hooks.cpp:L21317 |
| 204 | `HK-PRD-12` | `FUN_00765080 @ 0x00365E83` | `HK_PRD12_NakedStub` (L15335) | naked | FUN_00765080 @ 0x00765E83 case 5 entry: station descriptor +0x12 (EAX, float table 0x00B8F458 + value*0x30) | conditional | hooks.cpp:L21337 |
| 205 | `HK-SEL-01` | `FUN_005787f0 @ 0x001787F8` | `HK_SEL01_NakedStub` (L15357) | naked | FUN_005787f0 @ 0x005787F8 Editor mode selector button count override | conditional | hooks.cpp:L21362 |
| 206 | `HK-SEL-02` | `FUN_00577bd0 @ 0x00177EFD` | `HK_SEL02_NakedStub` (L15390) | naked | FUN_00577bd0 @ 0x00577EFD Editor selector button text dispatcher | checked (core_ok) | hooks.cpp:L21388 |
| 207 | `HK-SEL-04` | `FUN_00585670 @ 0x001856DF` | `HK_SEL04_NakedStub` (L15408) | naked | FUN_00585670 @ 0x005856DF Editor selector click handler and pack tracker | checked (core_ok) | hooks.cpp:L21414 |
| 208 | `HK-SEL-06` | `FUN_00585670 @ 0x001859BE` | `HK_SEL06_NakedStub` (L15444) | naked | Apply nation captions and visibility after native editor update | checked (core_ok) | hooks.cpp:L21429 |
| 209 | `HK-SEL-05` | `FUN_0057cd70 @ 0x0017CD70` | `HK_SEL05_NakedStub` (L15620) | naked | FUN_0057cd70 @ 0x0057CD70 PurchaseTree active vector router | checked (core_ok) | hooks.cpp:L21447 |
| 210 | `HK-TAB-01` | `FUN_00584470 @ 0x001845E9` | `HK_TAB01_NakedStub` (L15683) | naked | FUN_00584470 @ 0x005845E9 create-category-page mask gate | checked (core_ok) | hooks.cpp:L21465 |
| 211 | `HK-TAB-02` | `FUN_00587580 @ 0x001875E9` | `HK_TAB02_NakedStub` (L15696) | naked | FUN_00587580 @ 0x005875E9 apply-availability mask gate | checked (core_ok) | hooks.cpp:L21480 |
| 212 | `HK-TAB-03` | `FUN_00586B00 @ 0x00186B5E` | `HK_TAB03_NakedStub` (L15712) | naked | FUN_00586B00 @ 0x00586B5E present-category-count mask gate | checked (core_ok) | hooks.cpp:L21495 |
| 213 | `HK-TAB-04` | `FUN_00587C30 @ 0x00187DF4` | `HK_TAB04_NakedStub` (L15728) | naked | FUN_00587C30 @ 0x00587DF4 sync-category-mask gate | checked (core_ok) | hooks.cpp:L21510 |
| 214 | `HK-TAB-05` | `FUN_00587580 @ 0x00187605` | `HK_TAB05_NakedStub` (L15744) | naked | FUN_00587580 @ 0x00587605 category-tab flag writer | checked (core_ok) | hooks.cpp:L21525 |
| 215 | `HK-TAB-06` | `FUN_00587C30 @ 0x00187E30` | `HK_TAB06_NakedStub` (L15758) | naked | FUN_00587C30 @ 0x00587E30 category-tab flag writer | checked (core_ok) | hooks.cpp:L21540 |
| 216 | `HK-TAB-QB-01` | `FUN_00584470 @ 0x001845E1` | `HK_TAB_QB01_NakedStub` (L15795) | naked | FUN_00584470 @ 0x005845E1 QB create-category-page mask gate | checked (core_ok) | hooks.cpp:L21558 |
| 217 | `HK-TAB-QB-02` | `FUN_00587580 @ 0x001875E1` | `HK_TAB_QB02_NakedStub` (L15808) | naked | FUN_00587580 @ 0x005875E1 QB apply-availability mask gate | checked (core_ok) | hooks.cpp:L21573 |
| 218 | `HK-TAB-QB-03` | `FUN_00586B00 @ 0x00186B56` | `HK_TAB_QB03_NakedStub` (L15824) | naked | FUN_00586B00 @ 0x00586B56 QB present-category-count mask gate | checked (core_ok) | hooks.cpp:L21588 |
| 219 | `HK-TAB-QB-04` | `FUN_00587C30 @ 0x00187DEC` | `HK_TAB_QB04_NakedStub` (L15840) | naked | FUN_00587C30 @ 0x00587DEC QB sync-category-mask gate | checked (core_ok) | hooks.cpp:L21603 |
| 220 | `HK-QB-01` | `FUN_00520750 @ 0x00120750` | `HK_QB01_Detour` (L15860) | ordinary | FUN_00520750 @ 0x00520750 QB auto force-gen per-side entry guard | checked (core_ok) | hooks.cpp:L21621 |
| 221 | `HK-QB-UI-01` | `FUN_00672780 @ 0x00272780` | `HK_QB_UI01_Detour` (L15885) | ordinary | FUN_00672780 @ 0x00672780 QB setup side controls builder | checked (core_ok) | hooks.cpp:L21635 |
| 222 | `HK-QB-UI-02` | `FUN_00672780 @ 0x00272BD2` | `HK_QB_UI02_NakedStub` (L15902) | naked | FUN_00672780 @ 0x00672BD2 QB setup Service menu BS append | checked (core_ok) | hooks.cpp:L21649 |
| 223 | `HK-QB-UI-03` | `FUN_00673DD0 @ 0x00273DD0` | `HK_QB_UI03_Detour` (L15917) | ordinary | FUN_00673DD0 @ 0x00673DD0 QB setup Service selection visibility sync | checked (core_ok) | hooks.cpp:L21664 |
| 224 | `HK-QB-UI-04` | `FUN_00674060 @ 0x0027448B` | `HK_QB_UI04_NakedStub` (L15930) | naked | FUN_00674060 @ 0x0067448B QB summary Combat Force anchor lookup | checked (core_ok) | hooks.cpp:L21678 |
| 225 | `HK-QB-UI-05` | `FUN_00674760 @ 0x00274760` | `HK_QB_UI05_Detour` (L15952) | ordinary | FUN_00674760 @ 0x00674760 QB OK/Random per-side resolution | checked (core_ok) | hooks.cpp:L21693 |
| 226 | `HK-QB-UI-06` | `FUN_00675F80 @ 0x00275F80` | `HK_QB_UI06_Detour` (L15961) | ordinary | FUN_00675F80 @ 0x00675F80 QB launch config commit | checked (core_ok) | hooks.cpp:L21707 |
| 227 | `HK-QB-CF-01` | `FUN_00587C30 @ 0x00187E25` | `HK_QB_CF01_NakedStub` (L15985) | naked | FUN_00587C30 @ 0x00587E25 QB manual purchase category tab enable | checked (core_ok) | hooks.cpp:L21721 |
| 228 | `HK-QB-CF-02` | `FUN_0051F6F0 @ 0x0011F7D4` | `HK_QB_CF02_NakedStub` (L16015) | naked | FUN_0051F6F0 @ 0x0051F7D4 QB auto force-gen Mix category filter | checked (core_ok) | hooks.cpp:L21737 |
| 229 | `HK-SF-01` | `FUN_007238C0 @ 0x003238C0` | `HK_SF01_Detour` (L16113) | ordinary | FUN_007238C0 @ 0x007238C0 TOENode soft-factor init Typical nation-row scope | checked (core_ok) | hooks.cpp:L21757 |
| 230 | `HK-SF-02` | `FUN_0072D4A0 @ 0x0032D4A0` | `HK_SF02_Detour` (L16150) | ordinary | FUN_0072D4A0 @ 0x0072D4A0 Leadership Typical getter nation-row redirect | checked (core_ok) | hooks.cpp:L21771 |
| 231 | `HK-SF-03` | `FUN_0072D640 @ 0x0032D640` | `HK_SF03_Detour` (L16159) | ordinary | FUN_0072D640 @ 0x0072D640 Experience Typical getter nation-row redirect | checked (core_ok) | hooks.cpp:L21785 |
| 232 | `HK-SF-04` | `FUN_0072D7E0 @ 0x0032D7E0` | `HK_SF04_Detour` (L16168) | ordinary | FUN_0072D7E0 @ 0x0072D7E0 Motivation Typical getter nation-row redirect | checked (core_ok) | hooks.cpp:L21799 |
| 233 | `HK-SF-05` | `FUN_0072D980 @ 0x0032D980` | `HK_SF05_Detour` (L16177) | ordinary | FUN_0072D980 @ 0x0072D980 Fitness Typical getter nation-row redirect | checked (core_ok) | hooks.cpp:L21813 |
| 234 | `HK-SF-06` | `FUN_0072DB10 @ 0x0032DB10` | `HK_SF06_Detour` (L16186) | ordinary | FUN_0072DB10 @ 0x0072DB10 Supply Typical getter nation-row redirect | checked (core_ok) | hooks.cpp:L21827 |
| 235 | `HK-QB-SF-01` | `FUN_00520750 @ 0x0012094E` | `HK_QB_SF01_NakedStub` (L16206) | naked | FUN_00520750 @ 0x0052094E QB auto force-gen CMBS Supply and Fitness override | checked (core_ok) | hooks.cpp:L21841 |
| 236 | `HK-FMT-01` | `FUN_0057c040 @ 0x0017C21B` | `HK_FormatNodeText_NakedStub` (L16311) | naked | FUN_0057c040 @ 0x0057C21B Format TOENode display text override for CMBS vehicles and pools | checked (core_ok) | hooks.cpp:L21859 |
| 237 | `HK-AC-00` | `FUN_00711510 @ 0x00311510` | `HKAC00_NakedStub` (L17162) | naked | FUN_00711510 entry aggregate-buffer clear reset for converted counter categories | conditional | hooks.cpp:L21892 |
| 238 | `HK-AC-01` | `FUN_005142C0 @ 0x001142E0` | `HKAC01_NakedStub` (L17183) | naked | FUN_005142C0 @ 0x005142E0 Ammo+0x58 aggregate write diversion | conditional | hooks.cpp:L21906 |
| 239 | `HK-AC-02` | `FUN_005BBD50 @ 0x001BBD50` | `HKAC02_NakedStub` (L17198) | naked | FUN_005BBD50 entry launcher smallarm/Ammo counter diversion | conditional | hooks.cpp:L21920 |
| 240 | `HK-AC-03` | `FUN_007311E0 @ 0x00332AFA` | `HKAC03_NakedStub` (L17214) | naked | FUN_007311E0 @ 0x00732AFA loop-external Ammo+0x58 category translation | conditional | hooks.cpp:L21934 |
| 241 | `HK-AC-04` | `FUN_007311E0 @ 0x003331F5` | `HKAC04_NakedStub` (L17231) | naked | FUN_007311E0 @ 0x007331F5 display-loop bound extension for converted counter categories | conditional | hooks.cpp:L21949 |
| 242 | `HK-AC-05` | `FUN_00711510 @ 0x00311621` | `HKAC05_NakedStub` (L17273) | naked | FUN_00711510 epilogue aggregation-record release for non-display call sites | conditional | hooks.cpp:L21964 |
| 243 | `HK-AC-06` | `FUN_007311e0 @ 0x00332E48` | `HKAC06_NakedStub` (L17301) | naked | FUN_007311E0 @ 0x00732E48 vehicle-branch aggregation record start | conditional | hooks.cpp:L21984 |
| 244 | `HK-WC-01A` | `FUN_0058ad50 @ 0x0018C617` | `HKWC01a_NakedStub` (L16469) | naked | Editor YearPopup pre-create discrete index range | conditional | hooks.cpp:L22031 |
| 245 | `HK-WC-01B` | `FUN_0058ad50 @ 0x0018C621` | `HKWC01b_NakedStub` (L16480) | naked | Editor YearPopup post-create registration | conditional | hooks.cpp:L22045 |
| 246 | `HK-WC-02` | `FUN_0056ed30 @ 0x0016F258` | `HKWC02_NakedStub` (L16491) | naked | Editor popup numeric item formatter discrete year map | conditional | hooks.cpp:L22059 |
| 247 | `HK-WC-03` | `FUN_0058fba0 @ 0x0018FBA0` | `HKWC03_NakedStub` (L16508) | naked | Editor calendar & temperature discrete union validator | conditional | hooks.cpp:L22073 |
| 248 | `HK-WC-04` | `FUN_00591360 @ 0x001914A7` | `HKWC04_NakedStub` (L16533) | naked | Editor OK commit YearPopup index -> discrete year | conditional | hooks.cpp:L22087 |
| 249 | `HK-WC-05` | `FUN_00591820 @ 0x00191B72` | `HKWC05_NakedStub` (L16564) | naked | Editor map load scenario year -> YearPopup index | conditional | hooks.cpp:L22101 |
| 250 | `HK-WC-06A` | `FUN_00670e90 @ 0x002715D5` | `HKWC06a_NakedStub` (L16593) | naked | QB YearPopup pre-create discrete index range | conditional | hooks.cpp:L22115 |
| 251 | `HK-WC-06B` | `FUN_00670e90 @ 0x002715E1` | `HKWC06b_NakedStub` (L16604) | naked | QB YearPopup post-create registration | conditional | hooks.cpp:L22129 |
| 252 | `HK-WC-07` | `FUN_00670560 @ 0x00270922` | `HKWC07_NakedStub` (L16615) | naked | QB popup numeric item formatter discrete year map | conditional | hooks.cpp:L22143 |
| 253 | `HK-WC-08` | `FUN_00670e90 @ 0x00271670` | `HKWC08_NakedStub` (L16630) | naked | QB YearPopup enable check against discrete years | conditional | hooks.cpp:L22157 |
| 254 | `HK-WC-09` | `FUN_00670e90 @ 0x00271811` | `HKWC09_NakedStub` (L16657) | naked | QB Month validation year index -> discrete year | conditional | hooks.cpp:L22171 |
| 255 | `HK-WC-10` | `FUN_00670e90 @ 0x0027183A` | `HKWC10_NakedStub` (L16686) | naked | QB Month enable check against discrete month mask | conditional | hooks.cpp:L22185 |
| 256 | `HK-WC-11` | `FUN_00670e90 @ 0x002719DF` | `HKWC11_NakedStub` (L16712) | naked | QB Force selector call discrete year lookup | conditional | hooks.cpp:L22199 |
| 257 | `HK-WC-12` | `FUN_00675f80 @ 0x00276279` | `HKWC12_NakedStub` (L16742) | naked | QB force prep discrete year index -> year | conditional | hooks.cpp:L22213 |
| 258 | `HK-WC-13` | `FUN_00676740 @ 0x00276B06` | `HKWC13_NakedStub` (L16773) | naked | QB BattleParams discrete year index -> year | conditional | hooks.cpp:L22227 |
| 259 | `HK-WC-14` | `FUN_00674760 @ 0x00274837` | `HKWC14_NakedStub` (L16802) | naked | QB Random Weather uniform candidate sampler | conditional | hooks.cpp:L22241 |
| 260 | `HK-WC-15` | `FUN_00674760 @ 0x002748C8` | `HKWC15_NakedStub` (L16828) | naked | QB Random Ground uniform candidate sampler | conditional | hooks.cpp:L22262 |
| 261 | `HK-WC-16` | `FUN_006426a0 @ 0x002426A0` | `HKWC16_NakedStub` (L16854) | naked | MyPopupAnchor dtor untracks YearPopup pointer | conditional | hooks.cpp:L22283 |

<!-- END GENERATED HOOK MANIFEST -->

Regenerate with `python aio/tools/generate_hook_manifest.py --no-json` when `Hooks::Init` or `hooks.h` changes.
