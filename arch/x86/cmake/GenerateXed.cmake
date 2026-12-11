# Runs xed's generator in XED_OUTPUT_DIR. Fails unless the files it writes to XED_OUTPUT_DIR/obj
# are exactly the ones that XedGeneratedFiles.cmake lists.
#
#   cmake -DPython3_EXECUTABLE=<python> -DXED_OUTPUT_DIR=<dir> -P GenerateXed.cmake

include(${CMAKE_CURRENT_LIST_DIR}/XedGeneratedFiles.cmake)

set(XED_ENVIRONMENT PYTHONHASHSEED=0)
if(CMAKE_HOST_WIN32)
	list(APPEND XED_ENVIRONMENT OS=Windows_NT PYTHONPATH=${CMAKE_CURRENT_LIST_DIR}/../mbuild)
endif()

# Delete the output of earlier runs so that the file check sees only what this run writes.
file(REMOVE_RECURSE ${XED_OUTPUT_DIR}/obj)

execute_process(COMMAND ${CMAKE_COMMAND} -E env ${XED_ENVIRONMENT}
	${Python3_EXECUTABLE} ${CMAKE_CURRENT_LIST_DIR}/../xed/mfile.py --no-encoder just-gen
	WORKING_DIRECTORY ${XED_OUTPUT_DIR}
	OUTPUT_VARIABLE XED_OUTPUT
	ERROR_VARIABLE XED_OUTPUT)

# mfile.py exits with 1 after just-gen whether or not it succeeds. It prints [STOPPING] only on success.
if(NOT XED_OUTPUT MATCHES "\\[STOPPING\\]")
	message(FATAL_ERROR "xed's generator failed:\n${XED_OUTPUT}")
endif()

file(GLOB XED_ACTUAL_FILES RELATIVE ${XED_OUTPUT_DIR}/obj
	${XED_OUTPUT_DIR}/obj/*.c
	${XED_OUTPUT_DIR}/obj/*.h
	${XED_OUTPUT_DIR}/obj/include-private/*.h)
set(XED_LISTED_FILES ${XED_GENERATED_SOURCES} ${XED_GENERATED_HEADERS})

set(XED_UNLISTED_FILES ${XED_ACTUAL_FILES})
list(REMOVE_ITEM XED_UNLISTED_FILES ${XED_LISTED_FILES})
set(XED_MISSING_FILES ${XED_LISTED_FILES})
list(REMOVE_ITEM XED_MISSING_FILES ${XED_ACTUAL_FILES})

if(XED_UNLISTED_FILES OR XED_MISSING_FILES)
	message(FATAL_ERROR
		"xed's generator did not produce the files that XedGeneratedFiles.cmake lists. Update the list.\n"
		"Generated but not listed: ${XED_UNLISTED_FILES}\n"
		"Listed but not generated: ${XED_MISSING_FILES}")
endif()
