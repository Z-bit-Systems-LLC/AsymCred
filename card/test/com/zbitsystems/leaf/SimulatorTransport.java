/*
 * The tool's Transport over a jCardSim Simulator, with LeafOpenApplet
 * installed and selected - the jCardSim equivalent of being the card's
 * default applet, since LEAF readers never send an ISO SELECT.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) Z-bit Systems, LLC
 */
package com.zbitsystems.leaf;

import com.licel.jcardsim.base.Simulator;
import com.zbitsystems.leaf.tool.LeafProvisioner;
import com.zbitsystems.leaf.tool.Transport;

import javacard.framework.AID;

public final class SimulatorTransport implements Transport {

    public final Simulator simulator = new Simulator();
    public final AID aid = new AID(LeafProvisioner.APPLET_AID, (short) 0, (byte) LeafProvisioner.APPLET_AID.length);

    public SimulatorTransport() {
        simulator.installApplet(aid, LeafOpenApplet.class);
        simulator.selectApplet(aid);
    }

    @Override
    public byte[] transmit(byte[] command) {
        return simulator.transmitCommand(command);
    }

    /** A new reader session: the field drops and the applet is reselected. */
    public void reset() {
        simulator.reset();
        simulator.selectApplet(aid);
    }
}
