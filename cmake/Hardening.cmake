# cmake/Hardening.cmake
# Centralized compiler/linker flag policy: warnings, security hardening, LTO and
# sanitizers. Kept in functions so each target opts in explicitly and the flags
# stay consistent across examples/tests/benchmarks.

# --- strict warnings -------------------------------------------------------
function(wsx_apply_warnings target)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${target} PRIVATE
            -Wall -Wextra -Wpedantic
            -Wshadow -Wconversion -Wsign-conversion
            -Wcast-align -Wunused -Woverloaded-virtual
            -Wnull-dereference -Wdouble-promotion -Wformat=2)
    endif()
endfunction()

# --- production hardening --------------------------------------------------
# Implements the requested set:
#   -O3, stack protector, _FORTIFY_SOURCE, PIE/ASLR, RELRO+BIND_NOW, NX stack,
#   control-flow protection, and stack-clash protection.
function(wsx_apply_hardening target)
    if(NOT WSX_ENABLE_HARDENING)
        return()
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${target} PRIVATE
            $<$<CONFIG:Release>:-O3>
            # _FORTIFY_SOURCE needs an optimizing build to insert checks.
            $<$<CONFIG:Release>:-D_FORTIFY_SOURCE=2>
            -fstack-protector-strong       # stack canaries
            -fstack-clash-protection        # defeat stack-clash attacks
            -fPIE                           # position independent -> ASLR
            -fno-strict-aliasing            # avoid aliasing-based UB surprises
            -fvisibility=hidden)
        # Control-flow integrity hints (CET on x86, BTI/PAC on arm64).
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
            target_compile_options(${target} PRIVATE -fcf-protection=full)
        endif()
        target_link_options(${target} PRIVATE
            -pie                            # ASLR for the executable image
            -Wl,-z,relro -Wl,-z,now         # full RELRO: GOT read-only after load
            -Wl,-z,noexecstack              # NX stack
            -Wl,-z,separate-code)           # don't mix code & data pages
    endif()
endfunction()

# --- sanitizers (CI / debug) ----------------------------------------------
function(wsx_apply_sanitizers target)
    if(NOT WSX_ENABLE_SANITIZERS)
        return()
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${target} PRIVATE
            -fsanitize=address,undefined
            -fno-omit-frame-pointer -fno-sanitize-recover=all)
        target_link_options(${target} PRIVATE -fsanitize=address,undefined)
    endif()
endfunction()

# --- link-time optimization -----------------------------------------------
function(wsx_apply_lto target)
    if(NOT WSX_ENABLE_LTO)
        return()
    endif()
    include(CheckIPOSupported)
    check_ipo_supported(RESULT ipo_ok OUTPUT ipo_msg)
    if(ipo_ok)
        set_target_properties(${target} PROPERTIES
            INTERPROCEDURAL_OPTIMIZATION_RELEASE ON)
    else()
        message(STATUS "wsx: LTO unsupported: ${ipo_msg}")
    endif()
endfunction()
