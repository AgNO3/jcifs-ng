// Copyright 2026 Courville Software
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package jcifs.tests;


import static org.junit.Assert.assertEquals;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.Test;

import jcifs.context.SingletonContext;
import jcifs.dcerpc.DcerpcPipeHandle;
import jcifs.dcerpc.msrpc.MsrpcShareEnum;
import jcifs.dcerpc.ndr.NdrBuffer;
import jcifs.util.Encdec;


public class DcerpcAllocHintTest {

    @Test
    public void shareEnumHintCountsOnlyStubBytes () throws IOException {
        for ( int start : new int[] { 0, 32 } ) {
            byte[] data = new byte[start + 100];
            NdrBuffer buf = new NdrBuffer(data, start);
            new MsrpcShareEnum("192.168.1.254").encode(buf);

            assertEquals(start + 100, buf.getIndex());
            assertEquals(100, Encdec.dec_uint16le(data, start + 8));
            assertEquals(76, Encdec.dec_uint32le(data, start + 16));
        }
    }


    @Test
    public void eachFragmentAdvertisesRemainingStubBytes () throws IOException {
        char[] name = new char[5000]; // Force the request across three fragments.
        Arrays.fill(name, 'a');
        try ( RecordingPipe pipe = new RecordingPipe() ) {
            pipe.sendrecv(new MsrpcShareEnum(new String(name)));

            assertEquals(3, pipe.fragments.size());
            int remaining = 0;
            for ( int i = pipe.fragments.size() - 1; i >= 0; i-- ) {
                byte[] fragment = pipe.fragments.get(i);
                assertEquals(fragment.length, Encdec.dec_uint16le(fragment, 8));
                remaining += fragment.length - 24;
                assertEquals("alloc_hint in fragment " + i, remaining, Encdec.dec_uint32le(fragment, 16));
            }
        }
    }


    private static class RecordingPipe extends DcerpcPipeHandle {

        final List<byte[]> fragments = new ArrayList<>();


        RecordingPipe () throws IOException {
            super("ncacn_np:127.0.0.1[\\PIPE\\srvsvc]", SingletonContext.getInstance(), false);
        }


        @Override
        public void bind () {
            // The test transport starts bound.
        }


        @Override
        protected void doSendFragment ( byte[] buf, int off, int length ) {
            this.fragments.add(Arrays.copyOfRange(buf, off, off + length));
        }


        @Override
        protected int doSendReceiveFragment ( byte[] buf, int off, int length, byte[] response ) {
            doSendFragment(buf, off, length);
            // Reply with a single fragment containing an empty share enumeration.
            System.arraycopy(buf, off, response, 0, 16);
            response[ 2 ] = 2; // Response PDU
            response[ 3 ] = DCERPC_FIRST_FRAG | DCERPC_LAST_FRAG;
            Encdec.enc_uint16le((short) 48, response, 8);
            Arrays.fill(response, 16, 48, (byte) 0);
            Encdec.enc_uint32le(24, response, 16);
            return 48;
        }
    }
}
