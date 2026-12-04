cmake_minimum_required(VERSION 3.15)
project(aio_middleware LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Ensure the build targets 32-bit mode.
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(WARNING "Building in 64-bit mode! CMSF2 host requires 32-bit (x86). Pass -A Win32 to cmake generator.")
endif()

set(AIO_SOURCES
    src/aio_middleware.cpp
    src/hooks.cpp
    src/sv_slab.cpp
    src/shadow_table.cpp
    src/pak_loader.cpp
    src/personnel_equipment.cpp
    src/native_table_rebase.cpp
    src/canonical_tables.cpp
    src/binary_pack.cpp
    src/primary_private_route.cpp
    src/editor_selector.cpp
    src/ammo_counter_private.cpp
    src/grenade_table_union.cpp
    src/grenade_class5_pool_union.cpp
    src/station_mortar_union.cpp
    src/air_support_union.cpp
    src/aio_sound_private.cpp
    src/gun_primary_capability.cpp
    src/tow2b_repair.cpp
    src/qb_adapter.cpp
    src/db_private_pool.cpp
    src/source_asset_registry.cpp
    src/wave1_terrain_unlock.cpp
    src/foliage_table_union.cpp
    src/facade_style_table_union.cpp
    src/roof_style_table_union.cpp
    src/indep_building_runtime.cpp
    src/wall_damage_sidecar.cpp
    src/map_facade_gate.cpp
    src/weather_climate_unlock.cpp
)

set(AIO_HEADERS
    src/aio_runtime_install.h
    src/log.h
    src/hooks.h
    src/shadow_table.h
    src/canonical_tables.h
    src/pak_loader.h
    src/native_table_rebase.h
    src/vehicle_fx_table_union.h
    src/primary_private_route.h
    src/ammo_counter_private.h
    src/body_name_sites.generated.h
    src/static_descriptor_sites.generated.h
    src/primary_weapon_sites.generated.h
    src/vehicle_table_sites.generated.h
    src/ammo_table_sites.generated.h
    src/ammo_descriptor_sites.generated.h
    src/ammo_model_view_sites.generated.h
    src/ammo_counter_sites.generated.h
    src/crew_template_sites.generated.h
    src/pool_table_sites.generated.h
    src/station_descriptor_sites.generated.h
    src/name_view_sites.generated.h
    src/squad_sites.generated.h
    src/support_sites.generated.h
    src/personnel_appearance_sites.generated.h
    src/personnel_crew_definition_sites.generated.h
    src/personnel_crew_definition_bound_sites.generated.h
    src/personnel_d38_sites.generated.h
    src/personnel_d40_sites.generated.h
    src/personnel_profile_sites.generated.h
    src/personnel_smallarm_sites.generated.h
    src/personnel_smallarm_bound_sites.generated.h
    src/personnel_native_rows.h
    src/personnel_equipment.h
    src/grenade_table_union.h
    src/station_mortar_union.h
    src/station_mortar_sites.generated.h
    src/grenade_table_sites.generated.h
    src/grenade_class5_pool_union.h
    src/grenade_class5_pool_sites.generated.h
    src/editor_selector.h
    src/air_support_union.h
    src/air_support_sites.generated.h
    src/aio_sound_private.h
    src/gun_primary_capability.h
    src/tow2b_repair.h
    src/qb_adapter.h
    src/db_private_pool.h
    src/source_asset_registry.h
    src/wave1_terrain_unlock.h
    src/foliage_table_union.h
    src/foliage_table_sites.generated.h
    src/facade_style_table_union.h
    src/facade_style_sites.generated.h
    src/roof_style_table_union.h
    src/roof_style_sites.generated.h
    src/indep_building_runtime.h
    src/wall_damage_sidecar.h
    src/map_facade_gate.h
    src/weather_climate_unlock.h
)

add_library(aio_middleware SHARED ${AIO_SOURCES} ${AIO_HEADERS})

# The middleware DLL is the production artifact: link it directly into this
# project directory even when CMake's generated build tree is isolated.
set_target_properties(aio_middleware PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "$<1:${CMAKE_CURRENT_SOURCE_DIR}>"
    LIBRARY_OUTPUT_DIRECTORY "$<1:${CMAKE_CURRENT_SOURCE_DIR}>"
)
target_include_directories(aio_middleware PRIVATE src)

if(MSVC)
    target_compile_options(aio_middleware PRIVATE
        /W4
        /O2
        /EHsc
        /MD
        /utf-8
        /Zi
    )
    # Force the 32-bit binary target.
    target_link_options(aio_middleware PRIVATE
        /MACHINE:X86
        /DYNAMICBASE
        /NXCOMPAT
        /DEBUG:FULL
        /OPT:REF
        /OPT:ICF
        /EXPORT:AIO_Initialize=_AIO_Initialize@4
    )
endif()

# ---------------------------------------------------------------------------
# Hook manifest check
# Ensure aio/docs/hook_manifest.md matches Hooks::Init in src/hooks.cpp and
# declarations in src/hooks.h before building aio_middleware.
# ---------------------------------------------------------------------------
get_filename_component(AIO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
set(AIO_HOOK_MANIFEST_TOOL "${AIO_ROOT}/tools/generate_hook_manifest.py")
set(AIO_HOOK_MANIFEST_MARKDOWN "${AIO_ROOT}/docs/hook_manifest.md")
set(AIO_HOOK_MANIFEST_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/src/hooks.cpp")
set(AIO_HOOK_MANIFEST_HEADER "${CMAKE_CURRENT_SOURCE_DIR}/src/hooks.h")

find_package(Python3 COMPONENTS Interpreter)
if(NOT Python3_Interpreter_FOUND)
    message(FATAL_ERROR
        "Python 3 interpreter not found. It is required to check "
        "aio/docs/hook_manifest.md against Hooks::Init "
        "(aio/tools/generate_hook_manifest.py). Install Python 3 and re-run CMake.")
endif()

add_custom_target(check_hook_manifest
    COMMAND "${Python3_EXECUTABLE}"
            "${AIO_HOOK_MANIFEST_TOOL}"
            --check --no-json
            --source "${AIO_HOOK_MANIFEST_SOURCE}"
            --header "${AIO_HOOK_MANIFEST_HEADER}"
            --markdown "${AIO_HOOK_MANIFEST_MARKDOWN}"
    COMMENT "Checking aio/docs/hook_manifest.md against Hooks::Init"
    VERBATIM
)

add_dependencies(aio_middleware check_hook_manifest)
