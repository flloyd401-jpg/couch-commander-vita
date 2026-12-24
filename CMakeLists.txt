cmake_minimum_required(VERSION 3.10)

if(NOT DEFINED CMAKE_TOOLCHAIN_FILE)
  if(DEFINED ENV{VITASDK})
    set(CMAKE_TOOLCHAIN_FILE "$ENV{VITASDK}/share/vita.toolchain.cmake" CACHE PATH "toolchain file")
  else()
    message(FATAL_ERROR "Please define VITASDK to point to your SDK path!")
  endif()
endif()

project(CouchCommanderVita C)
include("${VITASDK}/share/vita.cmake" REQUIRED)

set(VITA_APP_NAME "Couch Commander")
set(VITA_TITLEID "CCMD00001")
set(VITA_VERSION "01.72")

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Os -ffunction-sections -fdata-sections -fmerge-all-constants -flto -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-inline-small-functions --param max-inline-insns-single=8")
# v01.69: -fno-inline-small-functions keeps segment 0 under the
# SCE-data page boundary after the Roku wake additions.
# Release would append -O3 AFTER -Os, bloating .text past a page boundary
# so vita-elf-create cannot fit SCE data before the next segment
# ("Cannot allocate ... segment 1 overlaps" + segfault). Keep -Os.
set(CMAKE_C_FLAGS_RELEASE "-Os -DNDEBUG")
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,--gc-sections")

add_executable(${PROJECT_NAME} src/main.c)

target_link_libraries(${PROJECT_NAME}
  vita2d
  SceDisplay_stub
  SceGxm_stub
  SceSysmodule_stub
  SceCtrl_stub
  SceTouch_stub
  SceNet_stub
  SceNetCtl_stub
  SceAppMgr_stub
  SceCommonDialog_stub
  ScePgf_stub
  SceIme_stub
  SceHttp_stub
  SceSsl_stub
  mbedtls
  mbedx509
  mbedcrypto
  ScePromoterUtil_stub
  z
  pthread
  m
)

# UNSAFE: in-app update extracts to ux0:ptmp/pkg and reads the
# installed head.bin from ux0:app -- a safe (sandboxed) self gets
# ENOENT 0x80010002 creating ux0:ptmp on hardware (v01.31).
vita_create_self(${PROJECT_NAME}.self ${PROJECT_NAME} UNSAFE)

# Updater helper (CCMDUPD01): promoter refuses install over the
# running title (0x80101114), so Install now installs+launches
# this helper, exits, and the helper promotes the update and
# relaunches Couch Commander (PSVitaAlive/NFSU2 pattern).
add_executable(updater src/updater.c)
target_link_libraries(updater
  vita2d
  SceDisplay_stub
  SceGxm_stub
  SceSysmodule_stub
  SceAppMgr_stub
  SceCommonDialog_stub
  ScePgf_stub
  ScePromoterUtil_stub
  mbedcrypto
  z
  m
)
vita_create_self(updater.self updater UNSAFE)
# Helper param.sfo matches PSVitaAlive PSVAUPDT1 exactly
# (v01.54): plain gd (the v01.48 gdc experiment did not stop
# the SceShell close dialog on hardware v01.50->51, v01.52->53),
# PARENTAL_LEVEL=1, APP_VER pinned 01.00. v01.61 redesign:
# the helper ONLY ever runs as its own bubble title. The
# v01.54-v01.60 LoadExec-into-main-slot path is removed: a
# running app may not write its own directory (0x8001000d)
# and the promoter refuses over the running title
# (0x80101114), so that slot could neither in-place nor
# promote. Main launches the bubble PSVitaAlive-style
# (LaunchAppByUri 0xFFFFF, main thread, ExitProcess now).
set(VITA_MKSFOEX_FLAGS "-s CATEGORY=gd -d PARENTAL_LEVEL=1" CACHE STRING "" FORCE)
vita_create_vpk(updater.vpk CCMDUPD01 updater.self
  VERSION "01.00"
  NAME "CC Updater"
  FILE sce_sys/icon0.png sce_sys/icon0.png
)

# vita.cmake accumulates pack/mksfo flags in cache vars across
# calls; reset so helper flags/title don't leak into main VPK.
set(VITA_PACK_VPK_FLAGS "" CACHE STRING "" FORCE)
set(VITA_MKSFOEX_FLAGS "-d PARENTAL_LEVEL=1" CACHE STRING "" FORCE)
set(resources "")
vita_create_vpk(${PROJECT_NAME}.vpk ${VITA_TITLEID} ${PROJECT_NAME}.self
  VERSION ${VITA_VERSION}
  NAME ${VITA_APP_NAME}
  FILE sce_sys/icon0.png sce_sys/icon0.png
  FILE sce_sys/pic0.png sce_sys/pic0.png
  FILE sce_sys/livearea/contents/template.xml sce_sys/livearea/contents/template.xml
  FILE sce_sys/livearea/contents/bg.png sce_sys/livearea/contents/bg.png
  FILE sce_sys/livearea/contents/startup.png sce_sys/livearea/contents/startup.png
  FILE ${CMAKE_BINARY_DIR}/updater.vpk updater.vpk
)
add_dependencies(${PROJECT_NAME}.vpk-vpk updater.vpk-vpk)
