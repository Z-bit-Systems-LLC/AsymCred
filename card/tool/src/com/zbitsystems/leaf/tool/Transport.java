/*
 * One APDU out, one response (data || SW1 SW2) back.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) Z-bit Systems, LLC
 */
package com.zbitsystems.leaf.tool;

import java.io.IOException;
import java.io.PrintStream;

public interface Transport {

    byte[] transmit(byte[] command) throws IOException;

    /** Status word of a response. */
    static int sw(byte[] response) {
        if (response.length < 2) {
            return -1;
        }
        return ((response[response.length - 2] & 0xFF) << 8) | (response[response.length - 1] & 0xFF);
    }

    /** Log every exchange as hex, for comparing against a real card. */
    static Transport tracing(Transport inner, PrintStream out) {
        return command -> {
            out.println(">> " + Hex.encode(command));
            byte[] response = inner.transmit(command);
            out.println("<< " + Hex.encode(response));
            return response;
        };
    }
}
