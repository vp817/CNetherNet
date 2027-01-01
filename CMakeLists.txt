cmake_minimum_required(VERSION 3.22)

project(CNetherNet)

if(TARGET nethernet)
	return()
endif()

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED TRUE)

set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(NO_EXAMPLES TRUE CACHE BOOL "" FORCE)
set(NO_TESTS TRUE CACHE BOOL "" FORCE)
set(NO_MEDIA TRUE CACHE BOOL "" FORCE)

if(APPLE AND NOT OPENSSL_ROOT_DIR AND NOT DEFINED ENV{OPENSSL_ROOT_DIR})
	execute_process(COMMAND brew --prefix openssl@3 OUTPUT_VARIABLE OPENSSL_ROOT_DIR OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
endif()

add_subdirectory(${PROJECT_SOURCE_DIR}/third_party/libdatachannel)

set(JUICE_UDP ${PROJECT_SOURCE_DIR}/third_party/libdatachannel/deps/libjuice/src/udp.c)
file(STRINGS ${JUICE_UDP} JUICE_RECVFROM REGEX "[^_a-z]recvfrom\\(")
if(NOT JUICE_RECVFROM)
	message(FATAL_ERROR "libjuice does not receive with recvfrom in udp.c anymore.")
endif()
set(JUICE_FILTER ${PROJECT_SOURCE_DIR}/nethernet/nn_juice_filter.h)
if(MSVC)
	set(JUICE_INCLUDE "/FI${JUICE_FILTER}")
else()
	set(JUICE_INCLUDE -include "${JUICE_FILTER}")
endif()
foreach(target juice juice-static)
	set_property(SOURCE ${JUICE_UDP} TARGET_DIRECTORY ${target} APPEND PROPERTY COMPILE_OPTIONS ${JUICE_INCLUDE})
endforeach()

find_package(OpenSSL 3 REQUIRED)

file(GLOB_RECURSE NETHERNET_FILES ${PROJECT_SOURCE_DIR}/nethernet/*.c)

add_library(nethernet STATIC ${NETHERNET_FILES})

target_include_directories(nethernet PUBLIC ${PROJECT_SOURCE_DIR})

if(MSVC)
	target_compile_options(nethernet PUBLIC /experimental:c11atomics)
endif()

target_compile_definitions(nethernet PRIVATE $<$<CONFIG:Debug>:_DEBUG>)
if(WIN32)
	target_compile_definitions(nethernet PRIVATE
		WIN32_LEAN_AND_MEAN
		NOMINMAX
	)
	target_link_libraries(nethernet PRIVATE ws2_32 bcrypt)
endif()

target_link_libraries(nethernet PRIVATE datachannel-static OpenSSL::SSL OpenSSL::Crypto)

if(BUILD_NETHERNET_TESTS)
	foreach(test server client drain http signaling lan xbox)
		string(SUBSTRING ${test} 0 1 first)
		string(SUBSTRING ${test} 1 -1 rest)
		string(TOUPPER ${first} first)
		set(target ${first}${rest}Test)
		add_executable(${target} ${PROJECT_SOURCE_DIR}/tests/${test}_test.c)
		target_link_libraries(${target} PRIVATE nethernet datachannel-static OpenSSL::SSL OpenSSL::Crypto)
	endforeach()
endif()
