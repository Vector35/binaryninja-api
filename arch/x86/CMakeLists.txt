cmake_minimum_required(VERSION 3.28 FATAL_ERROR)

project(arch_x86)

find_package(Python3 COMPONENTS Interpreter REQUIRED)

# Yasm uses FindPython rather than FindPython3. Share the selected interpreter.
set(Python_EXECUTABLE "${Python3_EXECUTABLE}")

OPTION(BUILD_SHARED_LIBS "Build shared libraries" OFF)
OPTION(YASM_BUILD_TESTS "Enable building of tests" OFF)
add_subdirectory(yasm)

include(cmake/XedGeneratedFiles.cmake)
list(TRANSFORM XED_GENERATED_SOURCES PREPEND ${PROJECT_BINARY_DIR}/obj/)
list(TRANSFORM XED_GENERATED_HEADERS PREPEND ${PROJECT_BINARY_DIR}/obj/)
file(GLOB XED_GENERATOR_INPUTS CONFIGURE_DEPENDS
	${PROJECT_SOURCE_DIR}/xed/*.py
	${PROJECT_SOURCE_DIR}/xed/pysrc/*.py
	${PROJECT_SOURCE_DIR}/mbuild/mbuild/*.py)
file(GLOB_RECURSE XED_DATAFILES CONFIGURE_DEPENDS ${PROJECT_SOURCE_DIR}/xed/datafiles/*)
add_custom_command(OUTPUT ${XED_GENERATED_SOURCES} ${XED_GENERATED_HEADERS}
	COMMAND ${CMAKE_COMMAND} -DPython3_EXECUTABLE=${Python3_EXECUTABLE} -DXED_OUTPUT_DIR=${PROJECT_BINARY_DIR}
		-P ${PROJECT_SOURCE_DIR}/cmake/GenerateXed.cmake
	DEPENDS ${XED_GENERATOR_INPUTS} ${XED_DATAFILES} ${PROJECT_SOURCE_DIR}/xed/VERSION
		cmake/GenerateXed.cmake cmake/XedGeneratedFiles.cmake
	COMMENT "Generating xed decoder sources"
	VERBATIM)

if(NOT BN_INTERNAL_BUILD)
	add_subdirectory(${PROJECT_SOURCE_DIR}/../.. ${PROJECT_BINARY_DIR}/api)
endif()

file(GLOB XED_SOURCES CONFIGURE_DEPENDS
	${PROJECT_SOURCE_DIR}/xed/src/common/*.c
	${PROJECT_SOURCE_DIR}/xed/src/dec/*.c)
list(APPEND XED_SOURCES ${XED_GENERATED_SOURCES})

# This accounts for the source code file replacement in
# https://github.com/intelxed/xed/blob/d41e876ba1bda5e53af2db74700216da29752fd7/datafiles/knc/files-no-avx512f.cfg#L58-L59
# See https://github.com/Vector35/binaryninja-api/issues/4617 for more details
# Note to who updates xed: the path replacement file may change, search for its name in the xed directory to find its
# newest location
list(REMOVE_ITEM XED_SOURCES ${PROJECT_SOURCE_DIR}/xed/src/common/xed-operand-values-interface-repl.c)
list(APPEND XED_SOURCES ${PROJECT_SOURCE_DIR}/xed/datafiles/avx512f/xed-operand-values-interface-uisa.c)

# xed is its own target so that generating its sources does not wait for the libraries that arch_x86 links.
add_library(xed OBJECT ${XED_SOURCES})

target_include_directories(xed
	PRIVATE ${PROJECT_SOURCE_DIR}/xed/include/public/xed
	PRIVATE ${PROJECT_SOURCE_DIR}/xed/include/private
	PRIVATE ${PROJECT_BINARY_DIR}/obj
	PRIVATE ${PROJECT_BINARY_DIR}/obj/include-private)

set_target_properties(xed PROPERTIES
	C_STANDARD 11
	POSITION_INDEPENDENT_CODE ON)

file(GLOB SOURCES CONFIGURE_DEPENDS *.cpp *.h)

if(DEMO)
	add_library(arch_x86 STATIC ${SOURCES} $<TARGET_OBJECTS:xed>)
else()
	add_library(arch_x86 SHARED ${SOURCES} $<TARGET_OBJECTS:xed>)
endif()

target_include_directories(arch_x86
	PRIVATE ${PROJECT_SOURCE_DIR}
	PRIVATE ${PROJECT_SOURCE_DIR}/xed/include/public/xed
	PRIVATE ${PROJECT_SOURCE_DIR}/xed/include/private
	PRIVATE ${PROJECT_BINARY_DIR}/obj
	PRIVATE ${PROJECT_BINARY_DIR}/obj/include-private)

add_compile_definitions(XED_DECODER XED_AMD_ENABLED XED_VIA_ENABLED XED_AVX XED_SUPPORTS_AVX512
	XED_MPX XED_CET XED_SUPPORTS_SHA XED_SUPPORTS_WBNOINVD XED_APX)

target_link_libraries(arch_x86 binaryninjaapi)

if(UNIX AND NOT APPLE)
	target_link_options(arch_x86 PRIVATE "LINKER:--exclude-libs,ALL")
endif()

set_target_properties(arch_x86 PROPERTIES
    CXX_STANDARD 20
	CXX_VISIBILITY_PRESET hidden
	CXX_STANDARD_REQUIRED ON
	C_STANDARD 11
    VISIBILITY_INLINES_HIDDEN ON
	POSITION_INDEPENDENT_CODE ON)

if(BN_INTERNAL_BUILD)
	bn_plugin(arch_x86)
	add_custom_command(TARGET arch_x86 POST_BUILD
		COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:yasm> ${BN_CORE_PLUGIN_DIR})
endif()
