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
import static org.junit.Assert.assertSame;
import static org.junit.Assert.fail;
import static org.mockito.Matchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.Semaphore;

import org.junit.Test;

import jcifs.CIFSContext;
import jcifs.Configuration;
import jcifs.DialectVersion;
import jcifs.internal.smb2.ServerMessageBlock2;
import jcifs.internal.smb2.Smb2Constants;
import jcifs.internal.smb2.Smb2SigningDigest;
import jcifs.internal.smb2.create.Smb2CloseRequest;
import jcifs.internal.smb2.create.Smb2CreateRequest;
import jcifs.internal.smb2.info.Smb2QueryInfoRequest;
import jcifs.util.transport.Request;
import jcifs.util.transport.Response;

/** Check which commands the transport sends together and how it prepares the remaining requests. */
public class SmbSignedCompoundTest {

    private static class Peer extends SmbTransportImpl {
        int sends;
        boolean redirect;

        Peer ( CIFSContext context, DialectVersion dialect ) throws Exception {
            super(context, null, 445, null, 0, false);
            field("smb2").setBoolean(this, true);
            field("selectedDialect").set(this, dialect);
            ( (Semaphore) field("credits").get(this) ).release(3);
        }

        private static Field field ( String name ) throws Exception {
            Field field = SmbTransportImpl.class.getDeclaredField(name);
            field.setAccessible(true);
            return field;
        }

        @Override
        public boolean isDisconnected () {
            return false;
        }

        @Override
        protected void doSend ( Request request ) {
            this.sends++;
            for ( Request part = request; part != null; part = part.getNext() ) {
                part.getResponse().received();
            }
        }

        @Override
        boolean checkStatus2 ( ServerMessageBlock2 request, Response response ) throws SmbException {
            if ( this.redirect ) {
                throw new DfsReferral(null);
            }
            return super.checkStatus2(request, response);
        }
    }

    private static void checkCompound ( DialectVersion dialect, boolean signed, boolean redirect, int sends ) throws Exception {
        Configuration config = mock(Configuration.class);
        when(config.getMaximumBufferSize()).thenReturn(65536);
        when(config.getResponseTimeout()).thenReturn(1000);
        when(config.isAllowCompound(anyString())).thenReturn(true);
        CIFSContext context = mock(CIFSContext.class);
        when(context.getConfig()).thenReturn(config);

        Smb2CreateRequest create = new Smb2CreateRequest(config, "movie");
        Smb2QueryInfoRequest query = new Smb2QueryInfoRequest(config);
        Smb2CloseRequest close = new Smb2CloseRequest(config, "movie");
        create.chain(query);
        create.chain(close);
        if ( signed ) {
            int revision = dialect == DialectVersion.SMB202 ? Smb2Constants.SMB2_DIALECT_0202 : Smb2Constants.SMB2_DIALECT_0210;
            create.setDigest(new Smb2SigningDigest(new byte[16], revision, null));
        }

        try ( Peer peer = new Peer(context, dialect) ) {
            peer.redirect = redirect;
            try {
                peer.sendrecv(create, null, Collections.<RequestParam>emptySet());
                if ( redirect ) {
                    fail("Missing DFS referral");
                }
            }
            catch ( DfsReferral referral ) {
                if ( !redirect ) {
                    throw referral;
                }
                assertSame(query, create.getNext());
                assertSame(close, query.getNext());
            }
            assertEquals(sends, peer.sends);
            if ( sends == 3 ) {
                // Both commands need the original CREATE file ID instead of the compound placeholder.
                byte[] wire = new byte[query.size()];
                query.encode(wire, 0);
                assertArrayEquals(create.getResponse().getFileId(), Arrays.copyOfRange(wire, 88, 104));
                close.encode(wire, 0);
                assertArrayEquals(create.getResponse().getFileId(), Arrays.copyOfRange(wire, 72, 88));
            }
        }
    }

    @Test
    public void signed202SplitsAndPropagatesFileId () throws Exception {
        checkCompound(DialectVersion.SMB202, true, false, 3);
    }

    @Test
    public void signed202RestoresTailOnReferral () throws Exception {
        checkCompound(DialectVersion.SMB202, true, true, 1);
    }

    @Test
    public void unsigned202AndSigned210StayCompound () throws Exception {
        checkCompound(DialectVersion.SMB202, false, false, 1);
        checkCompound(DialectVersion.SMB210, true, false, 1);
    }
}
