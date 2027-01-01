/*
 * © 2026 Courville Software
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */
package jcifs.smb;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.util.concurrent.Semaphore;

import org.junit.Test;

import jcifs.CIFSContext;
import jcifs.Configuration;
import jcifs.internal.SMBProtocolDecodingException;
import jcifs.internal.SmbNegotiationResponse;
import jcifs.internal.smb1.com.SmbComReadAndX;
import jcifs.internal.smb1.com.SmbComReadAndXResponse;
import jcifs.internal.smb2.Smb2Constants;
import jcifs.internal.smb2.Smb2EchoRequest;
import jcifs.internal.smb2.Smb2EchoResponse;
import jcifs.internal.smb2.Smb2SigningDigest;
import jcifs.internal.smb2.session.Smb2SessionSetupResponse;
import jcifs.util.Encdec;

/** Exercise receive framing with late replies and fragmented socket input. */
public class SmbTransportFramingTest {

    private static byte[] frame ( int size, long mid, boolean smb2 ) {
        byte[] frame = new byte[size + 4];
        Encdec.enc_uint32be(size, frame, 0);
        frame[4] = (byte) ( smb2 ? 0xFE : 0xFF );
        frame[5] = 'S';
        frame[6] = 'M';
        frame[7] = 'B';
        if ( smb2 ) {
            Encdec.enc_uint64le(mid, frame, 28);
        }
        else {
            Encdec.enc_uint16le((short) mid, frame, 34);
        }
        return frame;
    }

    private static SmbTransportImpl transport ( InputStream input, final boolean smb2 ) throws Exception {
        Configuration config = mock(Configuration.class);
        when(config.getReceiveBufferSize()).thenReturn(1024 * 1024);
        when(config.getMaximumBufferSize()).thenReturn(1024 * 1024);
        CIFSContext context = mock(CIFSContext.class);
        when(context.getConfig()).thenReturn(config);
        SmbTransportImpl transport = new SmbTransportImpl(context, null, 445, null, 0, false) {
            @Override
            public boolean isDisconnected () {
                return false;
            }

            @Override
            public boolean isSMB2 () {
                return smb2;
            }
        };
        Field field = SmbTransportImpl.class.getDeclaredField("smb2");
        field.setAccessible(true);
        field.setBoolean(transport, smb2);
        field = SmbTransportImpl.class.getDeclaredField("in");
        field.setAccessible(true);
        field.set(transport, input);
        field = SmbTransportImpl.class.getDeclaredField("negotiated");
        field.setAccessible(true);
        field.set(transport, mock(SmbNegotiationResponse.class));
        return transport;
    }

    private static Semaphore permits ( SmbTransportImpl transport ) throws Exception {
        Field field = SmbTransportImpl.class.getDeclaredField("credits");
        field.setAccessible(true);
        Semaphore result = (Semaphore) field.get(transport);
        result.drainPermits();
        return result;
    }

    private static void abandon ( SmbTransportImpl transport, long mid, Smb2SigningDigest digest ) {
        Configuration config = transport.getContext().getConfig();
        Smb2EchoRequest request = new Smb2EchoRequest(config);
        request.setDigest(digest);
        Smb2EchoResponse response = new Smb2EchoResponse(config);
        response.setMid(mid);
        transport.unregisterResponses(request, response);
    }

    @Test
    public void lateCompoundReturnsEachGrantOnce () throws Exception {
        byte[] compound = frame(152, 10, true);
        Encdec.enc_uint16le((short) 0x8001, compound, 4 + 14);
        Encdec.enc_uint32le(72, compound, 4 + 20);
        System.arraycopy(frame(80, 11, true), 4, compound, 4 + 72, 80);
        Encdec.enc_uint16le((short) 3, compound, 4 + 72 + 14);
        ByteArrayInputStream input = new ByteArrayInputStream(compound);
        try ( SmbTransportImpl t = transport(input, true) ) {
            Semaphore credits = permits(t);
            abandon(t, 10, null);
            abandon(t, 11, null);
            t.doSkip(t.peekKey());
            assertEquals(0x8001 + 3, credits.availablePermits());
            input.reset();
            t.doSkip(t.peekKey());
            assertEquals(0x8001 + 3, credits.availablePermits());
        }
    }

    @Test
    public void lateSmb1ReadReturnsOnePermit () throws Exception {
        ByteArrayInputStream input = new ByteArrayInputStream(frame(80, 10, false));
        try ( SmbTransportImpl t = transport(input, false) ) {
            Semaphore credits = permits(t);
            Configuration config = t.getContext().getConfig();
            SmbComReadAndXResponse response = new SmbComReadAndXResponse(config);
            response.setMid(10);
            t.unregisterResponses(new SmbComReadAndX(config), response);
            t.doSkip(t.peekKey());
            input.reset();
            t.doSkip(t.peekKey());
            assertEquals(1, credits.availablePermits());
        }
    }

    @Test
    public void discardedSignedReplyMustVerifyBeforeGrantingCredits () throws Exception {
        Smb2SigningDigest digest = new Smb2SigningDigest(new byte[16], Smb2Constants.SMB2_DIALECT_0210, null);
        byte[] reply = frame(80, 10, true);
        Encdec.enc_uint16le((short) 4, reply, 4 + 14);
        ByteArrayInputStream input = new ByteArrayInputStream(reply);
        try ( SmbTransportImpl t = transport(input, true) ) {
            Semaphore credits = permits(t);
            abandon(t, 10, digest);
            try {
                t.doSkip(t.peekKey());
                fail("Unsigned reply accepted");
            }
            catch ( IOException expected ) {
                assertEquals(0, credits.availablePermits());
            }
            digest.sign(reply, 4, 80, null, null);
            input.reset();
            t.doSkip(t.peekKey());
            assertEquals(4, credits.availablePermits());
        }
    }

    @Test
    public void invalidCompoundOffsetCannotConsumeNextFrame () throws Exception {
        byte[] reply = frame(80, 10, true);
        Encdec.enc_uint32le(72, reply, 4 + 20);
        try ( SmbTransportImpl t = transport(new ByteArrayInputStream(reply), true) ) {
            Semaphore credits = permits(t);
            abandon(t, 10, null);
            try {
                t.doSkip(t.peekKey());
                fail("Invalid compound offset accepted");
            }
            catch ( IOException expected ) {
                assertEquals(0, credits.availablePermits());
            }
        }
    }

    @Test
    public void interimGrantSurvivesFinalReplyBeforeWaiterWakes () throws Exception {
        try ( SmbTransportImpl t = transport(new ByteArrayInputStream(new byte[0]), true) ) {
            Semaphore credits = permits(t);
            Configuration config = t.getContext().getConfig();
            Smb2EchoResponse response = new Smb2EchoResponse(config);
            byte[] pending = frame(72, 10, true);
            Encdec.enc_uint32le(NtStatus.NT_STATUS_PENDING, pending, 4 + 8);
            Encdec.enc_uint16le((short) 5, pending, 4 + 14);
            Encdec.enc_uint32le(3, pending, 4 + 16);
            Encdec.enc_uint64le(42, pending, 4 + 32);
            pending[ 4 + 64 ] = 9;
            response.decode(pending, 4);
            t.responseReceived(response);
            assertEquals(5, credits.availablePermits());
            byte[] complete = frame(68, 10, true);
            Encdec.enc_uint32le(3, complete, 4 + 16);
            Encdec.enc_uint64le(42, complete, 4 + 32);
            complete[ 4 + 64 ] = 4;
            response.decode(complete, 4);
            t.responseReceived(response);
            t.unregisterResponses(new Smb2EchoRequest(config), response);
            assertEquals(5, credits.availablePermits());
        }
    }

    private static void assertSkipPreservesNextFrame ( int size, final int skipLimit, boolean smb2 ) throws Exception {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        wire.write(frame(size, 180, smb2));
        wire.write(frame(80, 185, smb2));
        ByteArrayInputStream input = new ByteArrayInputStream(wire.toByteArray()) {
            @Override
            public synchronized long skip ( long count ) {
                return super.skip(Math.min(count, skipLimit));
            }
        };
        SmbTransportImpl transport = transport(input, smb2);
        try {
            assertEquals(Long.valueOf(180), transport.peekKey());
            transport.doSkip(180L);
            assertEquals("Only the next frame should remain", 84, input.available());
            assertEquals(Long.valueOf(185), transport.peekKey());
        }
        finally {
            transport.release();
        }
    }

    @Test
    public void skipLargeSmb2Replies () throws Exception {
        for ( int size : new int[] { 65536, 65536 + 80, 131072 + 80, 1048576 + 80 } ) {
            assertSkipPreservesNextFrame(size, Integer.MAX_VALUE, true);
        }
    }

    @Test
    public void skipHandlesShortProgress () throws Exception {
        assertSkipPreservesNextFrame(256, 7, true);
    }

    @Test
    public void skipHandlesZeroProgress () throws Exception {
        assertSkipPreservesNextFrame(256, 0, true);
    }

    @Test
    public void skipSmb1Reply () throws Exception {
        assertSkipPreservesNextFrame(256, 7, false);
    }

    @Test(expected = EOFException.class)
    public void truncatedSkippedReplyFails () throws Exception {
        byte[] wire = frame(256, 180, true);
        SmbTransportImpl transport = transport(new ByteArrayInputStream(wire, 0, 100), true);
        try {
            transport.peekKey();
            transport.doSkip(180L);
        }
        finally {
            transport.release();
        }
    }

    @Test
    public void skipUnhandledCompoundTail () throws Exception {
        // Decode a real ECHO response, then discard a response with no caller.
        byte[] compound = frame(72 + 80, 180, true);
        Encdec.enc_uint16le((short) 64, compound, 8);
        Encdec.enc_uint16le((short) 13, compound, 16); // SMB2 ECHO
        Encdec.enc_uint32le(1, compound, 20); // server-to-client response
        Encdec.enc_uint32le(72, compound, 24); // NextCommand
        Encdec.enc_uint16le((short) 4, compound, 68); // ECHO structure size
        System.arraycopy(frame(80, 181, true), 4, compound, 76, 80);
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        wire.write(compound);
        wire.write(frame(80, 185, true));
        ByteArrayInputStream input = new ByteArrayInputStream(wire.toByteArray()) {
            @Override
            public synchronized long skip ( long count ) {
                return super.skip(Math.min(count, 7));
            }
        };
        SmbTransportImpl transport = transport(input, true);
        try {
            assertEquals(Long.valueOf(180), transport.peekKey());
            transport.doRecv(new Smb2EchoResponse(transport.getContext().getConfig()));
            assertEquals("Only the next frame should remain", 84, input.available());
            assertEquals(Long.valueOf(185), transport.peekKey());
        }
        finally {
            transport.release();
        }
    }

    @Test
    public void resynchronizeOnSmb2Header () throws Exception {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        wire.write(new byte[] { 0x11, 0x22, 0x33 });
        wire.write(frame(80, 185, true));
        ByteArrayInputStream input = new ByteArrayInputStream(wire.toByteArray());
        SmbTransportImpl transport = transport(input, true);
        try {
            assertEquals(Long.valueOf(185), transport.peekKey());
            transport.doSkip(185L);
            assertEquals(0, input.available());
        }
        finally {
            transport.release();
        }
    }

    private static byte[] sessionReply ( int size, int offset, int length ) {
        byte[] reply = frame(size, 1, true);
        Encdec.enc_uint16le((short) 64, reply, 4 + 4);
        Encdec.enc_uint16le((short) 1, reply, 4 + 12);
        Encdec.enc_uint32le(1, reply, 4 + 16);
        Encdec.enc_uint16le((short) 9, reply, 4 + 64);
        Encdec.enc_uint16le((short) offset, reply, 4 + 68);
        Encdec.enc_uint16le((short) length, reply, 4 + 70);
        return reply;
    }

    @Test
    public void signedSessionWithoutTokenRetainsAllWireBytes () throws Exception {
        Smb2SigningDigest digest = new Smb2SigningDigest(new byte[16], Smb2Constants.SMB2_DIALECT_0210, null);
        for ( int size : new int[] { 72, 80 } ) {
            byte[] reply = sessionReply(size, 0, 0);
            digest.sign(reply, 4, size, null, null);
            Smb2SessionSetupResponse response = new Smb2SessionSetupResponse(mock(Configuration.class));
            response.retainPayload();
            response.setReadSize(size);
            assertEquals(size, response.decode(reply, 4));
            assertEquals(0, response.getBlob().length);
            response.setDigest(digest);
            byte[] payload = response.getRawPayload();
            assertEquals(size, payload.length);
            assertTrue(response.verifySignature(payload, 0, payload.length));
        }
    }

    @Test
    public void sessionTokenAfterPaddingCountsPaddingOnce () throws Exception {
        byte[] reply = sessionReply(82, 80, 2);
        reply[84] = 11;
        reply[85] = 12;
        Smb2SessionSetupResponse response = new Smb2SessionSetupResponse(mock(Configuration.class));
        assertEquals(82, response.decode(reply, 4));
        assertArrayEquals(new byte[] { 11, 12 }, response.getBlob());
    }

    @Test(expected = SMBProtocolDecodingException.class)
    public void sessionTokenCannotOverlapFixedFields () throws Exception {
        new Smb2SessionSetupResponse(mock(Configuration.class)).decode(sessionReply(80, 70, 2), 4);
    }

    @Test(expected = SMBProtocolDecodingException.class)
    public void sessionTokenCannotExtendPastReply () throws Exception {
        new Smb2SessionSetupResponse(mock(Configuration.class)).decode(sessionReply(80, 78, 4), 4);
    }
}
