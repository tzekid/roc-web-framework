# Optional CMake integration for roc-web-framework passkeys (uzyn/passcay).
#
# Include this file from root CMakeLists.txt ONLY when RF_ENABLE_PASSKEYS=ON:
#   option(RF_ENABLE_PASSKEYS "Link optional WebAuthn/passkeys verifier into the host" OFF)
#   if(RF_ENABLE_PASSKEYS)
#     include("${CMAKE_CURRENT_SOURCE_DIR}/integrations/passkeys/passkeys.cmake")
#     rf_attach_passkeys(roc-web-app)
#   endif()

set(RF_PASSKEYS_DIR "${CMAKE_CURRENT_LIST_DIR}")

function(rf_attach_passkeys target)
  find_program(ZIG zig REQUIRED)
  set(rf_passkeys_obj "${CMAKE_CURRENT_BINARY_DIR}/rf-passkeys${CMAKE_C_OUTPUT_EXTENSION}")
  file(GLOB_RECURSE rf_passkeys_deps CONFIGURE_DEPENDS
    "${RF_PASSKEYS_DIR}/native/*.zig"
    "${RF_PASSKEYS_DIR}/vendor/passcay/src/*.zig"
    "${RF_PASSKEYS_DIR}/vendor/zbor/src/*.zig"
  )
  add_custom_command(
    OUTPUT "${rf_passkeys_obj}"
    COMMAND "${ZIG}" build-obj
      ${rf_zig_target}
      -O ReleaseSafe -lc -fPIC -fno-compiler-rt
      "-femit-bin=${rf_passkeys_obj}"
      --dep passcay --dep zbor
      "-Mroot=${RF_PASSKEYS_DIR}/native/passkeys_ffi.zig"
      --dep zbor
      "-Mpasscay=${RF_PASSKEYS_DIR}/vendor/passcay/src/public.zig"
      "-Mzbor=${RF_PASSKEYS_DIR}/vendor/zbor/src/main.zig"
    DEPENDS ${rf_passkeys_deps}
    VERBATIM
  )
  set_source_files_properties("${rf_passkeys_obj}" PROPERTIES EXTERNAL_OBJECT TRUE GENERATED TRUE)
  target_sources("${target}" PRIVATE "${rf_passkeys_obj}")
  target_include_directories("${target}" PRIVATE "${RF_PASSKEYS_DIR}/native")
  target_compile_definitions("${target}" PRIVATE RF_ENABLE_PASSKEYS=1)
endfunction()
