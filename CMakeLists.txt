cmake_minimum_required(VERSION 3.24)
project(wright_sde VERSION 4.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(WRIGHT_ENABLE_AGENTS "Enable optional synthesis plugin loader" OFF)

add_link_options(-fuse-ld=lld -Wl,-z,relro,-z,now -Wl,-z,noexecstack)

set(WRIGHT_HARDENING_FLAGS
    -fstack-protector-strong
    -fstack-clash-protection
    -fcf-protection=full
    $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-D_FORTIFY_SOURCE=3>
)

find_package(Qt6 6.12 REQUIRED COMPONENTS Core Gui Widgets Network Sql)
find_package(Qt6 6.12 QUIET COMPONENTS Svg)
find_package(Qt6 6.12 QUIET COMPONENTS Pdf)
find_package(Qt6 6.12 QUIET COMPONENTS Multimedia MultimediaWidgets)
find_package(ZLIB REQUIRED)
find_path(BLAKE3_INCLUDE_DIR NAMES blake3.h REQUIRED)
find_library(BLAKE3_LIBRARY NAMES blake3 REQUIRED)
set(CMAKE_AUTOMOC ON)

add_library(wright_abi INTERFACE)
target_include_directories(wright_abi INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_definitions(wright_abi INTERFACE
    WRIGHT_ENABLE_AGENTS=$<BOOL:${WRIGHT_ENABLE_AGENTS}>
)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/kernel_client.cpp")
    add_library(wright_ipc STATIC
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/kernel_client.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/kernel_client.hpp"
    )
    target_include_directories(wright_ipc PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/ui/src" "${BLAKE3_INCLUDE_DIR}")
    target_compile_options(wright_ipc PRIVATE -Wall -Wextra -Werror ${WRIGHT_HARDENING_FLAGS})
    target_link_libraries(wright_ipc PUBLIC wright_abi Qt6::Core Qt6::Network "${BLAKE3_LIBRARY}")

    add_executable(wright-ipc-test
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/kernel_client.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/kernel_client.hpp"
    )
    target_compile_definitions(wright-ipc-test PRIVATE WRIGHT_IPC_TEST_MAIN=1)
    target_include_directories(wright-ipc-test PRIVATE "${BLAKE3_INCLUDE_DIR}")
    target_compile_options(wright-ipc-test PRIVATE -Wall -Wextra -Werror ${WRIGHT_HARDENING_FLAGS})
    target_link_libraries(wright-ipc-test PRIVATE wright_abi Qt6::Core Qt6::Network "${BLAKE3_LIBRARY}")
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/main.cpp")
    add_executable(wright-ui
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/main.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/sde_docks.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_docking.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_docking.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_intel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_intel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_surfaces.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_surfaces.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_terminal.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_terminal.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_fluid.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_fluid.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_swarm_graph.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_swarm_graph.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_swarm_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_swarm_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_rde_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_rde_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_mde_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_mde_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_artifacts_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_artifacts_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_policy_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_policy_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_compliance_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_compliance_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_tools_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_tools_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_oss_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_oss_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_maia_live_widget.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_maia_live_widget.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_oss_fabric_widget.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_oss_fabric_widget.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_konektika_immune_widget.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_konektika_immune_widget.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_compute_mesh_widget.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_compute_mesh_widget.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_saasdex_workspace_widget.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_saasdex_workspace_widget.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_oss_command_hud.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_oss_command_hud.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_oss_telemetry_charts.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_oss_telemetry_charts.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_sovereign_workflow_widget.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_sovereign_workflow_widget.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_konektika_telemetry_widget.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_konektika_telemetry_widget.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_audit_sentinel_widget.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_audit_sentinel_widget.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_v2_panels.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_v2_panels.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_cicd_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_cicd_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_agent_chat_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_agent_chat_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_opencode_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_opencode_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_creative_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_creative_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_cad_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_cad_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_frontier_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_frontier_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_resource_governor.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_resource_governor.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_test_time_scaling.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_test_time_scaling.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_metrics.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_settings.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_settings.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_settings_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_settings_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_window.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/assets/fonts/fonts.qrc"
    )
    # Backdrop textures embedded into wright-ui via target-form resources (no
    # global AUTORCC change; fonts.qrc stays handled by the existing path).
    # BASE strips the assets/ prefix so runtime paths are :/backdrops/<file>.
    qt_add_resources(wright-ui wright_backdrops
        PREFIX "/"
        BASE "${CMAKE_CURRENT_SOURCE_DIR}/assets"
        FILES
            "${CMAKE_CURRENT_SOURCE_DIR}/assets/backdrops/cobalt-drift.jpg"
            "${CMAKE_CURRENT_SOURCE_DIR}/assets/backdrops/midnight-marble.jpg"
    )
    target_compile_options(wright-ui PRIVATE -Wall -Wextra -Werror ${WRIGHT_HARDENING_FLAGS})
    target_compile_definitions(wright-ui PRIVATE
        WRIGHT_HAS_QT_SVG=$<BOOL:${Qt6Svg_FOUND}>
        WRIGHT_HAS_QT_PDF=$<BOOL:${Qt6Pdf_FOUND}>
        WRIGHT_HAS_QT_MULTIMEDIA=$<BOOL:${Qt6Multimedia_FOUND}>
        WRIGHT_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
    )
    target_link_libraries(wright-ui PRIVATE
        wright_ipc
        Qt6::Widgets
        Qt6::Gui
        Qt6::Sql
        ZLIB::ZLIB
    )
    if(Qt6Svg_FOUND)
        target_link_libraries(wright-ui PRIVATE Qt6::Svg)
        message(STATUS "Wright SDE: WRIGHT_HAS_QT_SVG=1 (Qt6::Svg enabled)")
    else()
        message(STATUS "Wright SDE: WRIGHT_HAS_QT_SVG=0 (fallback rasterizer)")
    endif()
    if(Qt6Pdf_FOUND)
        target_link_libraries(wright-ui PRIVATE Qt6::Pdf)
        message(STATUS "Wright SDE: WRIGHT_HAS_QT_PDF=1 (Qt6::Pdf enabled)")
    else()
        message(STATUS "Wright SDE: WRIGHT_HAS_QT_PDF=0 (pdftoppm/structural fallback)")
    endif()
    if(Qt6Multimedia_FOUND AND Qt6MultimediaWidgets_FOUND)
        target_link_libraries(wright-ui PRIVATE Qt6::Multimedia Qt6::MultimediaWidgets)
        message(STATUS "Wright SDE: WRIGHT_HAS_QT_MULTIMEDIA=1 (Qt6 Multimedia preview enabled)")
    else()
        message(STATUS "Wright SDE: WRIGHT_HAS_QT_MULTIMEDIA=0 (static preview fallback)")
    endif()
    if(WRIGHT_ENABLE_AGENTS)
        target_link_libraries(wright-ui PRIVATE ${CMAKE_DL_LIBS})
    endif()

    add_executable(wright-terminal-test
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_terminal_test.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_terminal.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_terminal.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_fluid.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_fluid.hpp"
    )
    target_include_directories(wright-terminal-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/ui/src")
    target_compile_options(wright-terminal-test PRIVATE -Wall -Wextra -Werror ${WRIGHT_HARDENING_FLAGS})
    target_link_libraries(wright-terminal-test PRIVATE Qt6::Widgets Qt6::Gui Qt6::Core ZLIB::ZLIB)

    add_executable(wright-swarm-test
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_swarm_test.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_swarm_graph.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_swarm_graph.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_swarm_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_swarm_panel.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_fluid.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_fluid.hpp"
    )
    target_include_directories(wright-swarm-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/ui/src")
    target_compile_options(wright-swarm-test PRIVATE -Wall -Wextra -Werror ${WRIGHT_HARDENING_FLAGS})
    target_link_libraries(wright-swarm-test PRIVATE wright_ipc Qt6::Widgets Qt6::Gui Qt6::Core)

    add_executable(wright-dock-test
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_dock_test.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_docking.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_docking.hpp"
    )
    target_include_directories(wright-dock-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/ui/src")
    target_compile_options(wright-dock-test PRIVATE -Wall -Wextra -Werror ${WRIGHT_HARDENING_FLAGS})
    target_link_libraries(wright-dock-test PRIVATE Qt6::Widgets Qt6::Gui Qt6::Core)

    add_executable(wright-opencode-test
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_opencode_test.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_opencode_panel.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_opencode_panel.hpp"
    )
    target_include_directories(wright-opencode-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/ui/src")
    target_compile_options(wright-opencode-test PRIVATE -Wall -Wextra -Werror ${WRIGHT_HARDENING_FLAGS})
    target_link_libraries(wright-opencode-test PRIVATE Qt6::Widgets Qt6::Gui Qt6::Core)

    add_executable(wright-resource-governor-test
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_resource_governor_test.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_resource_governor.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_resource_governor.hpp"
    )
    target_include_directories(wright-resource-governor-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/ui/src")
    target_compile_options(wright-resource-governor-test PRIVATE -Wall -Wextra -Werror ${WRIGHT_HARDENING_FLAGS})

    add_executable(wright-test-time-scaling-test
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_test_time_scaling_test.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_test_time_scaling.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/ui/src/wright_test_time_scaling.hpp"
    )
    target_include_directories(wright-test-time-scaling-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/ui/src")
    target_compile_options(wright-test-time-scaling-test PRIVATE -Wall -Wextra -Werror ${WRIGHT_HARDENING_FLAGS})
endif()
