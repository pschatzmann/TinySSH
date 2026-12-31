# Tests in one process: client and server are connected in memory
add_executable(tinyssh_tests test_main.cpp test_keys.cpp test_commands.cpp test_loopback.cpp test_fuzz.cpp)
target_link_libraries(tinyssh_tests PRIVATE tinyssh_desktop)
target_compile_options(tinyssh_tests PRIVATE -Wall -Wextra -Werror)
# Exchanges the keys often; checks for new clients at once
target_compile_definitions(tinyssh_tests PRIVATE TINYSSH_REKEY_BYTES=20000 TINYSSH_ACCEPT_INTERVAL_MS=0)
# The fuzz tests are split so that they can run in parallel
foreach(group keys_ cipher_ buffer_ commands_ loopback_ flow_ fuzz_no_access
        fuzz_before_encryption_1 fuzz_before_encryption_2 fuzz_before_encryption_3
        fuzz_after_login_1 fuzz_after_login_2 fuzz_hostile_server_1 fuzz_hostile_server_2)
  add_test(NAME ${group} COMMAND tinyssh_tests ${group})
  set_tests_properties(${group} PROPERTIES TIMEOUT 120)
endforeach()

# The SFTP server with the SFTP client
add_executable(tinysftp_server_tests test_main.cpp test_sftp_server.cpp)
target_link_libraries(tinysftp_server_tests PRIVATE tinyssh_desktop)
target_compile_options(tinysftp_server_tests PRIVATE -Wall -Wextra -Werror)
target_compile_definitions(tinysftp_server_tests PRIVATE TINYSSH_REKEY_BYTES=50000 TINYSSH_ACCEPT_INTERVAL_MS=0)
foreach(group server_files server_fuzz_1 server_fuzz_2)
  add_test(NAME sftp_${group} COMMAND tinysftp_server_tests ${group})
  set_tests_properties(sftp_${group} PROPERTIES TIMEOUT 120)
endforeach()

# Tests with a short keepalive time
add_executable(tinyssh_timeout_tests test_main.cpp test_timeouts.cpp)
target_link_libraries(tinyssh_timeout_tests PRIVATE tinyssh_desktop)
target_compile_options(tinyssh_timeout_tests PRIVATE -Wall -Wextra -Werror)
target_compile_definitions(tinyssh_timeout_tests PRIVATE TINYSSH_KEEPALIVE_MS=300 TINYSSH_ACCEPT_INTERVAL_MS=0)
add_test(NAME timeouts COMMAND tinyssh_timeout_tests timeouts_)
set_tests_properties(timeouts PROPERTIES TIMEOUT 60)

# The SFTP client with the SFTP server of OpenSSH, which is started without SSH
find_program(SFTP_SERVER_EXECUTABLE sftp-server
  PATHS /usr/lib/openssh /usr/libexec/openssh /usr/libexec /usr/lib/ssh /usr/local/libexec)
if(SFTP_SERVER_EXECUTABLE)
  add_executable(tinysftp_tests test_main.cpp test_sftp.cpp)
  target_link_libraries(tinysftp_tests PRIVATE tinyssh_desktop)
  target_compile_options(tinysftp_tests PRIVATE -Wall -Wextra -Werror)
  target_compile_definitions(tinysftp_tests PRIVATE SFTP_SERVER="${SFTP_SERVER_EXECUTABLE}")
  foreach(group sftp_files sftp_fuzz_1 sftp_fuzz_2)
    add_test(NAME ${group} COMMAND tinysftp_tests ${group})
    set_tests_properties(${group} PROPERTIES TIMEOUT 120)
  endforeach()
else()
  message(WARNING "sftp-server not found: the SFTP tests are not available")
endif()

# Tests with OpenSSH over the local network
add_executable(interop_server interop/interop_server.cpp interop/main.cpp)
target_link_libraries(interop_server PRIVATE tinyssh_desktop)
target_compile_options(interop_server PRIVATE -Wall -Wextra -Werror)
# accept() of the emulator waits 200 ms if there is no new connection
target_compile_definitions(interop_server PRIVATE TINYSSH_ACCEPT_INTERVAL_MS=2000)
add_executable(interop_client interop/interop_client.cpp interop/main.cpp)
target_link_libraries(interop_client PRIVATE tinyssh_desktop)
target_compile_options(interop_client PRIVATE -Wall -Wextra -Werror)

find_program(SSH_EXECUTABLE ssh)
find_program(SSHD_EXECUTABLE sshd PATHS /usr/sbin /usr/local/sbin /sbin)
find_program(SSH_KEYGEN_EXECUTABLE ssh-keygen)
if(SSH_EXECUTABLE AND SSH_KEYGEN_EXECUTABLE)
  add_test(NAME openssh_client
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/interop/openssh_client.sh $<TARGET_FILE:interop_server>)
  set_tests_properties(openssh_client PROPERTIES TIMEOUT 180)
else()
  message(WARNING "ssh not found: the test openssh_client is not available")
endif()
if(SSHD_EXECUTABLE AND SSH_KEYGEN_EXECUTABLE)
  add_test(NAME openssh_server COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/interop/openssh_server.sh
    $<TARGET_FILE:interop_client> ${SSHD_EXECUTABLE})
  set_tests_properties(openssh_server PROPERTIES TIMEOUT 180)
else()
  message(WARNING "sshd not found: the test openssh_server is not available")
endif()
