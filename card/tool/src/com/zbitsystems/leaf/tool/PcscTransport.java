/*
 * A PC/SC reader through javax.smartcardio.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) Z-bit Systems, LLC
 */
package com.zbitsystems.leaf.tool;

import java.io.IOException;
import java.util.List;
import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardException;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.TerminalFactory;

public final class PcscTransport implements Transport, AutoCloseable {

    private final Card card;
    private final CardChannel channel;

    private PcscTransport(Card card) {
        this.card = card;
        this.channel = card.getBasicChannel();
    }

    public static List<CardTerminal> terminals() throws CardException {
        return TerminalFactory.getDefault().terminals().list();
    }

    /**
     * Connect to the first reader whose name contains `nameFilter` (any
     * reader if null) and has a card present.
     */
    public static PcscTransport connect(String nameFilter) throws IOException {
        try {
            for (CardTerminal t : terminals()) {
                if ((nameFilter == null || t.getName().contains(nameFilter)) && t.isCardPresent()) {
                    return new PcscTransport(t.connect("*"));
                }
            }
        } catch (CardException e) {
            throw new IOException("PC/SC: " + e.getMessage(), e);
        }
        throw new IOException("no card present" + (nameFilter == null ? "" : " in a reader matching \"" + nameFilter + "\""));
    }

    @Override
    public byte[] transmit(byte[] command) throws IOException {
        try {
            return channel.transmit(new CommandAPDU(command)).getBytes();
        } catch (CardException e) {
            throw new IOException("PC/SC: " + e.getMessage(), e);
        }
    }

    @Override
    public void close() {
        try {
            card.disconnect(false);
        } catch (CardException ignored) {
            // Card already gone: nothing to release.
        }
    }
}
