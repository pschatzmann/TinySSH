# Builds the sketches for the desktop with the Arduino emulator. Port 22 needs special
# rights there, so the servers are built with port 2222.
foreach(name wifi-ssh-server ethernet-ssh-server wifi-ssh-client ethernet-ssh-client
        wifi-sftp-client)
  file(READ ${name}/${name}.ino sketch)
  string(REPLACE "Server wifi(22)" "Server wifi(2222)" sketch "${sketch}")
  string(REPLACE "Server eth(22)" "Server eth(2222)" sketch "${sketch}")
  file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/${name}.cpp "#include <Arduino.h>\n${sketch}")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${name}/${name}.ino)
  add_executable(${name} ${CMAKE_CURRENT_BINARY_DIR}/${name}.cpp)
  target_link_libraries(${name} PRIVATE tinyssh_desktop)
endforeach()
