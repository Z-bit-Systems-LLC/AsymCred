# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Z-bit Systems, LLC

# asymcred::leaf - reader-side LEAF Verified (MIFARE DUOX Open
# Application) transaction, certificate profile and W40-2 encoding. As
# with PKOC, one translation unit per concern: a reader that only encodes
# an Open ID it already holds does not link the state machine.
add_library(asymcred_leaf STATIC
    src/leaf.c
    src/leaf_cert.c
    src/leaf_w40.c
)

target_include_directories(asymcred_leaf
    PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)

target_link_libraries(asymcred_leaf PUBLIC asymcred_core)

target_compile_features(asymcred_leaf PUBLIC c_std_11)

add_library(asymcred::leaf ALIAS asymcred_leaf)
