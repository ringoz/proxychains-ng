#
# proxychains-ng test suite.
#
# POSIX: the small C clients are launched through the real proxychains4
# wrapper; the Python driver owns the SOCKS5/HTTP/UDP harness and writes a
# configuration file per scenario.
#
# Windows cross builds: chain_test runs under the toolchain's
# CMAKE_CROSSCOMPILING_EMULATOR (Wine).  chain_test uses the same Python
# harness because Wine shares the host loopback.
#

set(PXC_HARNESS "${CMAKE_CURRENT_SOURCE_DIR}/harness/socks5.py")

if(WIN32)

  add_executable(pxc_chain_test win32/chain_test.c)
  target_link_libraries(pxc_chain_test PRIVATE ${PXC_CORE_TARGET} ws2_32)
  target_compile_options(pxc_chain_test PRIVATE -Wall -Wextra -Wno-unused-parameter)
  pxc_sanitize_target(pxc_chain_test)
  pxc_copy_asan_runtime(pxc_chain_test)

  add_executable(pxc_udp_header_test win32/udp_header_test.c)
  target_link_libraries(pxc_udp_header_test PRIVATE ${PXC_CORE_TARGET} ws2_32)
  target_compile_options(pxc_udp_header_test PRIVATE -Wall -Wextra -Wno-unused-parameter)
  pxc_sanitize_target(pxc_udp_header_test)
  pxc_copy_asan_runtime(pxc_udp_header_test)


  set(PXC_TEST_EMULATOR "")
  if(CMAKE_CROSSCOMPILING_EMULATOR)
    string(JOIN " " PXC_TEST_EMULATOR ${CMAKE_CROSSCOMPILING_EMULATOR})
  endif()

  add_test(NAME win32_chain_test
    COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/win32/chain_test.py"
            --binary "$<TARGET_FILE:pxc_chain_test>"
            --emulator "${PXC_TEST_EMULATOR}"
            --harness "${PXC_HARNESS}"
            --timeout 30)
  set_tests_properties(win32_chain_test PROPERTIES TIMEOUT 90)

  add_test(NAME win32_udp_header_bounds COMMAND pxc_udp_header_test)
  set_tests_properties(win32_udp_header_bounds PROPERTIES TIMEOUT 30)

  if(PXC_SANITIZE)
    set_tests_properties(win32_chain_test win32_udp_header_bounds
      PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1")
  endif()

  if(PXC_WIN_HOOKS_SUPPORTED)
    add_executable(pxc_inject_client win32/inject_client.c)
    target_link_libraries(pxc_inject_client PRIVATE ws2_32)
    target_compile_options(pxc_inject_client PRIVATE -Wall -Wextra -Wno-unused-parameter)

    add_executable(pxc_dns_client win32/dns_client.c)
    target_link_libraries(pxc_dns_client PRIVATE ws2_32)
    target_compile_options(pxc_dns_client PRIVATE -Wall -Wextra -Wno-unused-parameter)

    add_executable(pxc_udp_client win32/udp_client.c)
    target_link_libraries(pxc_udp_client PRIVATE ws2_32)
    target_compile_options(pxc_udp_client PRIVATE -Wall -Wextra -Wno-unused-parameter)

    add_executable(pxc_spawn_client win32/spawn_client.c)
    target_link_libraries(pxc_spawn_client PRIVATE shell32)
    target_compile_options(pxc_spawn_client PRIVATE -Wall -Wextra -Wno-unused-parameter)

    add_executable(pxc_tcp_fail_client win32/tcp_fail_client.c)
    target_link_libraries(pxc_tcp_fail_client PRIVATE ws2_32)
    target_compile_options(pxc_tcp_fail_client PRIVATE -Wall -Wextra -Wno-unused-parameter)

    add_test(NAME win32_inject_test
      COMMAND "${Python3_EXECUTABLE}"
              "${CMAKE_CURRENT_SOURCE_DIR}/win32/inject_test.py"
              --launcher "$<TARGET_FILE:proxychains4>"
              --client "$<TARGET_FILE:pxc_inject_client>"
              --emulator "${PXC_TEST_EMULATOR}"
              --harness "${PXC_HARNESS}"
              --timeout 40)
    set_tests_properties(win32_inject_test PROPERTIES TIMEOUT 120)

    add_test(NAME win32_inject_two_hop
      COMMAND "${Python3_EXECUTABLE}"
              "${CMAKE_CURRENT_SOURCE_DIR}/win32/inject_test.py"
              --launcher "$<TARGET_FILE:proxychains4>"
              --client "$<TARGET_FILE:pxc_inject_client>"
              --emulator "${PXC_TEST_EMULATOR}"
              --harness "${PXC_HARNESS}"
              --hops 2
              --timeout 40)
    set_tests_properties(win32_inject_two_hop PROPERTIES TIMEOUT 120)

    add_test(NAME win32_dns_wide
      COMMAND "${Python3_EXECUTABLE}"
              "${CMAKE_CURRENT_SOURCE_DIR}/win32/dns_test.py"
              --launcher "$<TARGET_FILE:proxychains4>"
              --client "$<TARGET_FILE:pxc_dns_client>"
              --emulator "${PXC_TEST_EMULATOR}"
              --harness "${PXC_HARNESS}"
              --mode wide
              --timeout 40)
    set_tests_properties(win32_dns_wide PROPERTIES TIMEOUT 120)

    add_test(NAME win32_dns_ansi
      COMMAND "${Python3_EXECUTABLE}"
              "${CMAKE_CURRENT_SOURCE_DIR}/win32/dns_test.py"
              --launcher "$<TARGET_FILE:proxychains4>"
              --client "$<TARGET_FILE:pxc_dns_client>"
              --emulator "${PXC_TEST_EMULATOR}"
              --harness "${PXC_HARNESS}"
              --mode ansi
              --timeout 40)
    set_tests_properties(win32_dns_ansi PROPERTIES TIMEOUT 120)

    add_test(NAME win32_child_inject
      COMMAND "${Python3_EXECUTABLE}"
              "${CMAKE_CURRENT_SOURCE_DIR}/win32/child_test.py"
              --launcher "$<TARGET_FILE:proxychains4>"
              --spawner "$<TARGET_FILE:pxc_spawn_client>"
              --client "$<TARGET_FILE:pxc_inject_client>"
              --emulator "${PXC_TEST_EMULATOR}"
              --harness "${PXC_HARNESS}"
              --timeout 40)
    set_tests_properties(win32_child_inject PROPERTIES TIMEOUT 120)

    foreach(mode sendto wsa connected reopen)
      add_test(NAME win32_udp_${mode}
        COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/win32/udp_test.py"
                --launcher "$<TARGET_FILE:proxychains4>"
                --client "$<TARGET_FILE:pxc_udp_client>"
                --emulator "${PXC_TEST_EMULATOR}"
                --harness "${PXC_HARNESS}"
                --mode ${mode}
                --timeout 40)
      set_tests_properties(win32_udp_${mode} PROPERTIES TIMEOUT 120)
    endforeach()

    add_test(NAME win32_udp_fail
      COMMAND "${Python3_EXECUTABLE}"
              "${CMAKE_CURRENT_SOURCE_DIR}/win32/udp_fail_test.py"
              --launcher "$<TARGET_FILE:proxychains4>"
              --client "$<TARGET_FILE:pxc_udp_client>"
              --emulator "${PXC_TEST_EMULATOR}"
              --timeout 30)
    set_tests_properties(win32_udp_fail PROPERTIES TIMEOUT 90)

    add_test(NAME win32_udp_fail_wsa
      COMMAND "${Python3_EXECUTABLE}"
              "${CMAKE_CURRENT_SOURCE_DIR}/win32/udp_fail_test.py"
              --launcher "$<TARGET_FILE:proxychains4>"
              --client "$<TARGET_FILE:pxc_udp_client>"
              --emulator "${PXC_TEST_EMULATOR}"
              --mode wsa
              --timeout 30)
    set_tests_properties(win32_udp_fail_wsa PROPERTIES TIMEOUT 90)

    add_test(NAME win32_tcp_fail
      COMMAND "${Python3_EXECUTABLE}"
              "${CMAKE_CURRENT_SOURCE_DIR}/win32/tcp_fail_test.py"
              --launcher "$<TARGET_FILE:proxychains4>"
              --client "$<TARGET_FILE:pxc_tcp_fail_client>"
              --emulator "${PXC_TEST_EMULATOR}"
              --timeout 30)
    set_tests_properties(win32_tcp_fail PROPERTIES TIMEOUT 90)

    add_test(NAME win32_udp_stress
      COMMAND "${Python3_EXECUTABLE}"
              "${CMAKE_CURRENT_SOURCE_DIR}/win32/udp_stress_test.py"
              --launcher "$<TARGET_FILE:proxychains4>"
              --client "$<TARGET_FILE:pxc_udp_client>"
              --emulator "${PXC_TEST_EMULATOR}"
              --harness "${PXC_HARNESS}"
              --timeout 90)
    set_tests_properties(win32_udp_stress PROPERTIES TIMEOUT 180)
  endif()

else()

  add_executable(pxc_tcp_client posix/tcp_client.c)
  target_compile_options(pxc_tcp_client PRIVATE -Wall)
  pxc_sanitize_target(pxc_tcp_client)

  add_executable(pxc_udp_client posix/udp_client.c)
  target_compile_options(pxc_udp_client PRIVATE -Wall)
  pxc_sanitize_target(pxc_udp_client)

  set(PXC_POSIX_SCENARIOS
    tcp_basic
    tcp_two_hop
    dns_basic
    localnet_bypass
    dnat
    strict_dead
    dynamic_dead
    malformed_config
    udp_basic
    udp_two_hop
    udp_reopen
    udp_filter_bypass
    udp_filter_proxy
    udp_non_socks5)

  foreach(scenario IN LISTS PXC_POSIX_SCENARIOS)
    add_test(NAME posix_${scenario}
      COMMAND "${Python3_EXECUTABLE}"
              "${CMAKE_CURRENT_SOURCE_DIR}/posix/run_proxychains.py"
              --scenario "${scenario}"
              --proxychains "$<TARGET_FILE:proxychains4>"
              --tcp-client "$<TARGET_FILE:pxc_tcp_client>"
              --udp-client "$<TARGET_FILE:pxc_udp_client>"
              --harness "${PXC_HARNESS}"
              --timeout 20)
    set_tests_properties(posix_${scenario} PROPERTIES TIMEOUT 90)
    if(PXC_SANITIZE)
      set_tests_properties(posix_${scenario} PROPERTIES
        ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0:verify_asan_link_order=0:abort_on_error=1;UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1;TSAN_OPTIONS=halt_on_error=1")
    endif()
  endforeach()

endif()
