# SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
# SPDX-License-Identifier: Apache-2.0

find_package(Git QUIET)
set(revision "unknown")
if(GIT_FOUND)
  execute_process(
    COMMAND ${GIT_EXECUTABLE} describe --always --dirty --abbrev=7 --exclude=*
    WORKING_DIRECTORY "${APP_DIR}"
    OUTPUT_VARIABLE description
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
    RESULT_VARIABLE status
  )
  if(status EQUAL 0)
    set(revision "${description}")
  endif()
endif()
file(CONFIGURE OUTPUT "${OUT_FILE}"
  CONTENT "#define TEST_APP_REVISION \"@revision@\"\n" @ONLY)
