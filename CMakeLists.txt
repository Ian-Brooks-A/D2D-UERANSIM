cmake_minimum_required(VERSION 3.17)
project(ueransim)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_C_STANDARD 11)

include_directories(src)

#################### SUB DIRECTORIES ####################

add_subdirectory(src/ext)
add_subdirectory(src/utils)
add_subdirectory(src/asn/asn1c)
add_subdirectory(src/asn/rrc)
add_subdirectory(src/asn/ngap)
add_subdirectory(src/lib)
add_subdirectory(src/gnb)
add_subdirectory(src/ue)

#################### GNB EXECUTABLE ####################

add_executable(nr-gnb src/gnb.cpp)

target_link_libraries(nr-gnb pthread)

target_compile_options(nr-gnb PRIVATE -Wall -Wextra -pedantic)

target_link_libraries(nr-gnb asn-rrc)
target_link_libraries(nr-gnb asn-ngap)
target_link_libraries(nr-gnb common-lib)
target_link_libraries(nr-gnb gnb)

#################### UE EXECUTABLE ####################

add_executable(nr-ue src/ue.cpp)
target_link_libraries(nr-ue pthread)
target_compile_options(nr-ue PRIVATE -Wall -Wextra -pedantic)

target_link_libraries(nr-ue common-lib)
target_link_libraries(nr-ue ue)

###################### IF BINDER ######################
add_library(devbnd SHARED src/binder.cpp)
target_compile_options(devbnd PRIVATE -D_GNU_SOURCE -Wall -Wextra)
target_link_options(devbnd PRIVATE -nostartfiles)
target_link_libraries(devbnd dl)

#################### CLI EXECUTABLE ####################
add_executable(nr-cli src/cli.cpp)
target_link_libraries(nr-cli pthread)
target_compile_options(nr-cli PRIVATE -Wall -Wextra -pedantic)

target_link_libraries(nr-cli common-lib)

#################### TEST EXECUTABLES ####################
add_executable(nas-prose-test src/tests/nas_prose_roundtrip.cpp)
target_compile_options(nas-prose-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(nas-prose-test common-lib)

add_executable(pc5-pdu-test
  src/tests/pc5_pdu_test.cpp
  src/ue/prose/pc5_mock.cpp
)
target_compile_options(pc5-pdu-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(pc5-pdu-test common-lib)

add_executable(pc5-udp-mock-test
  src/tests/pc5_udp_mock_test.cpp
  src/ue/prose/pc5_mock.cpp
  src/ue/prose/pc5_udp_mock.cpp
)
target_compile_options(pc5-udp-mock-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(pc5-udp-mock-test common-lib)

add_executable(prose-task-smoke-test
  src/tests/prose_task_smoke_test.cpp
)
target_compile_options(prose-task-smoke-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(prose-task-smoke-test ue)

add_executable(pc5-event-test
  src/tests/pc5_event_test.cpp
  src/ue/prose/pc5_mock.cpp
  src/ue/prose/pc5_udp_mock.cpp
)
target_compile_options(pc5-event-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(pc5-event-test common-lib pthread)

add_executable(pc5-security-test
  src/tests/pc5_security_test.cpp
  src/ue/prose/pc5_mock.cpp
  src/ue/prose/pc5_udp_mock.cpp
)
target_compile_options(pc5-security-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(pc5-security-test common-lib pthread)

add_executable(relay-kdf-test
  src/tests/relay_kdf_test.cpp
)
target_compile_options(relay-kdf-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(relay-kdf-test common-lib pthread)

add_executable(relay-e2e-test
  src/tests/relay_e2e_test.cpp
  src/ue/prose/relay_flow.cpp
)
target_compile_options(relay-e2e-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(relay-e2e-test common-lib pthread)

add_executable(pc5-restricted-disc-test
  src/tests/pc5_restricted_disc_test.cpp
  src/ue/prose/pc5_mock.cpp
)
target_compile_options(pc5-restricted-disc-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(pc5-restricted-disc-test common-lib)

add_executable(direct-comm-pdu-test
  src/tests/direct_comm_pdu_test.cpp
  src/lib/pc5/direct_comm_pdu.cpp
)
target_compile_options(direct-comm-pdu-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(direct-comm-pdu-test common-lib)

add_executable(direct-comm-e2e-test
  src/tests/direct_comm_e2e_test.cpp
  src/lib/pc5/direct_comm_pdu.cpp
  src/ue/prose/pc5_mock.cpp
  src/ue/prose/pc5_direct_comm_flow.cpp
)
target_compile_options(direct-comm-e2e-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(direct-comm-e2e-test common-lib pthread)

add_executable(pc5-policy-test
  src/tests/pc5_policy_test.cpp
  src/ue/prose/pc5_direct_comm_flow.cpp
)
target_compile_options(pc5-policy-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(pc5-policy-test common-lib pthread)

add_executable(dcr-security-test
  src/tests/dcr_security_test.cpp
  src/ue/prose/relay_flow.cpp
)
target_compile_options(dcr-security-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(dcr-security-test common-lib pthread)

add_executable(direct-comm-keystore-test
  src/tests/direct_comm_keystore_test.cpp
  src/ue/prose/direct_comm_keystore.cpp
)
target_compile_options(direct-comm-keystore-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(direct-comm-keystore-test common-lib pthread)

add_executable(direct-comm-service-hooks-test
  src/tests/direct_comm_service_hooks_test.cpp
  src/ue/prose/pc5_direct_comm_flow.cpp
  src/ue/prose/direct_comm_keystore.cpp
)
target_compile_options(direct-comm-service-hooks-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(direct-comm-service-hooks-test common-lib pthread)

add_executable(direct-comm-replay-window-test
  src/tests/direct_comm_replay_window_test.cpp
  src/ue/prose/pc5_direct_comm_flow.cpp
)
target_compile_options(direct-comm-replay-window-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(direct-comm-replay-window-test common-lib pthread)

add_executable(direct-comm-timeout-test
  src/tests/direct_comm_timeout_test.cpp
  src/ue/prose/pc5_direct_comm_flow.cpp
)
target_compile_options(direct-comm-timeout-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(direct-comm-timeout-test common-lib pthread)

add_executable(direct-comm-repeat-sessions-test
  src/tests/direct_comm_repeat_sessions_test.cpp
  src/ue/prose/pc5_direct_comm_flow.cpp
)
target_compile_options(direct-comm-repeat-sessions-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(direct-comm-repeat-sessions-test common-lib pthread)

add_executable(direct-comm-observability-test
  src/tests/direct_comm_observability_test.cpp
  src/ue/prose/pc5_direct_comm_flow.cpp
)
target_compile_options(direct-comm-observability-test PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(direct-comm-observability-test common-lib pthread)
