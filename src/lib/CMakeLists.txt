file(GLOB_RECURSE HDR_FILES *.hpp)
file(GLOB_RECURSE SRC_FILES *.cpp)

# The repo's SCTP implementation currently targets Linux kernel SCTP.
# On non-Linux (e.g. macOS), exclude SCTP sources to keep unit tests buildable.
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  list(FILTER HDR_FILES EXCLUDE REGEX ".*/sctp/.*\\.hpp$")
  list(FILTER SRC_FILES EXCLUDE REGEX ".*/sctp/.*\\.cpp$")
endif()

add_library(common-lib ${HDR_FILES} ${SRC_FILES})

target_compile_options(common-lib PRIVATE -Wall -Wextra -pedantic -Wno-unused-parameter)

target_include_directories(common-lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

target_link_libraries(common-lib utils)
target_link_libraries(common-lib asn-ngap)
target_link_libraries(common-lib asn-rrc)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_link_libraries(common-lib sctp) # Linux SCTP
endif()
