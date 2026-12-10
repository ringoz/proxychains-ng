# Generate the version header from tools/version.sh (git describe).
#
# Invoked both at configure time and from a custom target on every build.
# The file is only rewritten when its contents change, so a build does not
# rebuild version.o (and everything below it) just because this script ran.

execute_process(
  COMMAND sh "${PXC_VERSION_SCRIPT}"
  WORKING_DIRECTORY "${PXC_SOURCE_DIR}"
  OUTPUT_VARIABLE PXC_VERSION
  OUTPUT_STRIP_TRAILING_WHITESPACE
  RESULT_VARIABLE PXC_VERSION_RESULT
)

if(NOT PXC_VERSION_RESULT EQUAL 0 OR PXC_VERSION STREQUAL "")
  file(READ "${PXC_SOURCE_DIR}/VERSION" PXC_VERSION)
  string(STRIP "${PXC_VERSION}" PXC_VERSION)
endif()

set(PXC_CONTENT "#define VERSION \"${PXC_VERSION}\"\n")

set(PXC_OLD_CONTENT "")
if(EXISTS "${PXC_OUTPUT}")
  file(READ "${PXC_OUTPUT}" PXC_OLD_CONTENT)
endif()

if(NOT PXC_OLD_CONTENT STREQUAL PXC_CONTENT)
  file(WRITE "${PXC_OUTPUT}" "${PXC_CONTENT}")
endif()
