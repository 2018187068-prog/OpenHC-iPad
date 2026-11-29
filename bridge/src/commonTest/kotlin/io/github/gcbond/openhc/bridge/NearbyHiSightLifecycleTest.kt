package io.github.gcbond.openhc.bridge

import io.github.gcbond.openhc.bridge.auth.invoke
import io.github.gcbond.openhc.core.hisight.HiSightConfig
import io.github.gcbond.openhc.core.hisight.control.*
import io.github.gcbond.openhc.core.hisight.Vectors
import io.github.gcbond.openhc.core.hisight.hex
import kotlinx.serialization.json.*
import kotlin.test.*

/** Real common production protocol and platform CTR, with a scripted peer.
 * Not phone, native socket, Apple sink or physical-device acceptance. */
class NearbyHiSightLifecycleTest {
    private val key=ByteArray(16){it.toByte()}
    private val config=HiSightConfig(1280,720,1280,720,30,160)
    private val date="2026-01-02 13:04:05 PM Fri"
    private fun hs(consumer:HiSightVideoConsumer=HiSightVideoConsumer{true})=NearbyHiSightLifecycle(config,consumer){date}.also{it.begin(7236,key);it.connected(3)}
    private fun frame(text:String)=ControlFraming.encode(text.encodeToByteArray())
    private fun crypt(data:ByteArray,iv:ByteArray)=assertNotNull(invoke(14,key=key,a=iv,c=data,size=data.size))
    private fun cipher(text:String):ByteArray {
        val iv=ByteArray(16){0x55};return ControlFraming.encode(iv+crypt(text.encodeToByteArray(),iv))
    }
    private fun open(event:io.github.gcbond.openhc.core.nearby.Fe35SessionEvent,encrypted:Boolean=true):String {
        val f=assertNotNull(event.frame);val p=f.copyOfRange(4,f.size)
        return if(encrypted)crypt(p.copyOfRange(16,p.size),p.copyOfRange(0,16)).decodeToString() else p.decodeToString()
    }
    private fun request(method:String,n:Int,body:String="",extra:String="")="$method * RTSP/1.0\r\nCSeq: $n\r\n$extra"+
        (if(body.isEmpty())"\r\n" else "Content-Type: text/parameters\r\nContent-Length: "+body.length+"\r\n\r\n"+body)
    private fun announce(s:NearbyHiSightLifecycle) {
        val ack=s.feed(3,frame(request("ANNOUNCE",10,RtspTemplates.ANNOUNCE_BODY))).single()
        assertEquals(RtspTemplates.ok(10,date),open(ack,false))
    }
    private fun setup(s:NearbyHiSightLifecycle,remote:Int=-1):Int {
        announce(s)
        val out=s.feed(3,cipher(request("SET_PARAMETER",11,"his_trigger_method: SETUP\r\n")))
        assertEquals(2,out.size);assertEquals(RtspTemplates.setup(2),open(out[1]))
        val reply="RTSP/1.0 200 OK\r\nCSeq: 2\r\nTransport: RTP/AVP/UDP;unicast;server_port=8000;remotectl_port=$remote\r\n\r\n"
        val ready=s.feed(3,cipher(reply));assertEquals(listOf("HISIGHT_NEGOTIATED","HISIGHT_CONNECT"),ready.map{it.kind})
        assertEquals(4,ready[1].channel);assertEquals(8000,ready[1].byteCount);return 2
    }
    @Test fun announceWireIsExactReferenceAndConnectIsOneShot() {
        val s=NearbyHiSightLifecycle(config,HiSightVideoConsumer{true}){date}
        val con=s.begin(7236,key).single();assertEquals(3,con.channel);assertEquals(7236,con.byteCount)
        assertTrue(s.begin(7236,key).isEmpty());assertFails{s.begin(7237,key)}
        val raw=assertNotNull(s.connected(3).single().frame)
        assertEquals(142,raw.size);assertContentEquals(byteArrayOf(0,0,0,0x8a.toByte()),raw.copyOf(4))
        assertEquals(RtspTemplates.ANNOUNCE,raw.copyOfRange(4,raw.size).decodeToString())
        assertFails{s.connected(3)};s.close();assertFails{s.begin(7236,key)}
    }
    @Test fun coalescedPlainAnnounceThenEncryptedGetSwitchPerFrame() {
        val s=hs();val query="his_version\r\nhis_audio_codecs\r\nhis_video_formats\r\nhis_uibc_capability\r\n"
        val bytes=frame(request("ANNOUNCE",10,RtspTemplates.ANNOUNCE_BODY))+cipher(request("GET_PARAMETER",11,query))
        val out=bytes.flatMap{s.feed(3,byteArrayOf(it))};assertEquals(2,out.size)
        assertEquals(RtspTemplates.ok(10,date),open(out[0],false))
        val reply=open(out[1]);assertTrue(reply.contains("his_version: 1.1\r\n"));assertTrue(reply.contains("codecs 1;fps 30"))
        assertFalse(reply.contains("his_audio"));assertFalse(reply.contains("his_uibc"));s.close()
    }
    @Test fun setupPlayWaitForActualVideoAndOptionalRemoteInOrder() {
        for(remote in listOf(-1,8001)) {
            val s=hs();setup(s,remote);assertFails{s.connected(5)}
            val video=s.connected(4)
            val play=if(remote!=-1) {
                assertEquals("HISIGHT_CONNECT",video.single().kind);assertEquals(5,video.single().channel)
                assertEquals(remote,video.single().byteCount);s.connected(5)
            } else video
            assertEquals(RtspTemplates.play(3),open(play.single()))
            assertEquals("HISIGHT_PLAY_ACCEPTED",s.feed(3,cipher("RTSP/1.0 200 OK\r\nCSeq: 3\r\n\r\n")).single().kind)
            assertFails{s.connected(4)};s.close()
        }
    }
    @Test fun optionsAndKeepaliveFollowReferenceWithoutDescribeOrUrlRouting() {
        val s=hs();announce(s)
        val out=s.feed(3,cipher(request("OPTIONS",11)));assertEquals(2,out.size)
        assertEquals(RtspTemplates.options(2,date),open(out[1]))
        assertEquals(1,s.feed(3,cipher(request("OPTIONS",12))).size)
        val alive=s.feed(3,cipher("GET_PARAMETER rtsp://untrusted.invalid:9999/a RTSP/1.0\r\nDate: \r\nCSeq: 13\r\n"))
        assertEquals(RtspTemplates.getParameterOk(13,""),open(alive.single()))
        assertFails{s.feed(3,cipher(request("DESCRIBE",14)))};s.close()
    }
    @Test fun badCipherUnsupportedVersionCseqAndDuplicateSetupFailClosed() {
        for(mode in 0..4) {
            val s=hs()
            assertFails {
                when(mode) {
                    0->s.feed(3,frame(request("ANNOUNCE",10,"encrypt_description: encrypt_list=aes128ctr;version=2\r\n")))
                    1->{announce(s);s.feed(3,frame("GET_PARAMETER * RTSP/1.0\r\nCSeq: 9\r\n\r\n"))}
                    2->{announce(s);s.feed(3,cipher("RTSP/1.0 200 OK\r\nCSeq: 999\r\n\r\n"))}
                    3->{setup(s);s.feed(3,cipher(request("SET_PARAMETER",12,"his_trigger_method: SETUP\r\n")))}
                    else->s.feed(3,frame(request("GET_PARAMETER",10)))
                }
            };s.close()
        }
    }
    @Test fun declaredDecoderBoundsAndH264AreNotSilentlyExpanded() {
        assertFails{HiSightConfig(1,1,1,1,1,1,touchInput=true)}
        for(formats in listOf("codecs 2;width 32;height 32;fps 30","codecs 1;width 4096;height 2160;fps 60")) {
            val s=hs();announce(s)
            assertFails {
                s.feed(3,cipher(request("SET_PARAMETER",11,"his_video_formats: $formats\r\n")))
                s.feed(3,cipher(request("SET_PARAMETER",12,"his_trigger_method: SETUP\r\n")))
                s.feed(3,cipher("RTSP/1.0 200 OK\r\nCSeq: 2\r\nTransport: RTP/AVP/UDP;server_port=8000\r\n\r\n"))
            };s.close()
        }
    }
    @Test fun controlEofAfterPlayKeepsVideoButVideoEofEndsAndCloseIsIdempotent() {
        val s=hs();setup(s);s.connected(4)
        s.feed(3,cipher("RTSP/1.0 200 OK\r\nCSeq: 3\r\n\r\n"))
        assertTrue(s.closed(3).isEmpty());assertTrue(s.active)
        assertEquals("HISIGHT_ENDED",s.closed(4).single().kind);assertFalse(s.active)
        s.close();s.close();assertFails{s.feed(4,byteArrayOf(0))}
        val partial=hs();partial.feed(3,byteArrayOf(0));assertFails{partial.closed(3)};partial.close()
    }
    @Test fun peerTeardownAckPrecedesOwnTeardownAndTerminal() {
        val s=hs();announce(s)
        val out=s.feed(3,cipher(request("SET_PARAMETER",11,"his_trigger_method: TEARDOWN\r\n")))
        assertEquals(listOf("HISIGHT_WRITE","HISIGHT_WRITE","HISIGHT_ENDED"),out.map{it.kind})
        assertEquals(RtspTemplates.ok(11,date),open(out[0]));assertEquals(RtspTemplates.teardown(2),open(out[1]));assertFalse(s.active)
    }
    @Test fun malformedLengthPartialVideoEofAndRemoteIngressNeverClaimMedia() {
        val bad=hs();assertFails{bad.feed(3,byteArrayOf(-1,-1,-1,-1))};bad.close()
        val video=hs();setup(video);video.connected(4);video.feed(4,byteArrayOf(0))
        assertFails{video.closed(4)};video.close()
        val remote=hs();setup(remote,8001);remote.connected(4);remote.connected(5)
        assertFails{remote.feed(5,byteArrayOf(1))};remote.close()
    }
    @Test fun goldenRtpPesActuallyReachesExistingVideoDecoderAndBorrowedDataIsWiped() {
        var calls=0;var borrowed=ByteArray(0)
        val s=hs(HiSightVideoConsumer{calls++;borrowed=it.data;assertEquals(90000L,it.pts90k);true})
        setup(s);s.connected(4)
        val wire=Vectors.section("video").jsonArray.first().jsonObject.getValue("stream").hex()
        for(b in wire)assertTrue(s.feed(4,byteArrayOf(b)).isEmpty())
        assertEquals(1,calls);assertTrue(borrowed.all{it==0.toByte()});s.close()
        assertFails{s.feed(4,wire)};assertEquals(1,calls)
    }
    @Test fun coalescedErrorPreservesEarlierReplyThenTeardownAndRejectsLateInput() {
        val s=hs();announce(s)
        assertFails{s.feed(3,cipher(request("GET_PARAMETER",11))+byteArrayOf(-1,-1,-1,-1))}
        assertFalse(s.active)
        val out=s.failureWrites();assertEquals(2,out.size)
        assertEquals(RtspTemplates.getParameterOk(11,""),open(out[0]))
        assertEquals(RtspTemplates.teardown(2),open(out[1]))
        assertTrue(s.failureWrites().isEmpty());assertFails{s.feed(3,cipher(request("OPTIONS",12)))}
    }
    @Test fun partialControlEofAfterPlayAndSinkFailureRemainTerminal() {
        val partial=hs();setup(partial);partial.connected(4)
        partial.feed(3,cipher("RTSP/1.0 200 OK\r\nCSeq: 3\r\n\r\n"));partial.feed(3,byteArrayOf(0))
        assertFails{partial.closed(3)};partial.close()
        val wire=Vectors.section("video").jsonArray.first().jsonObject.getValue("stream").hex()
        var calls=0
        val failed=hs(HiSightVideoConsumer{calls++;false});setup(failed);failed.connected(4)
        assertFails{failed.feed(4,wire+wire)};assertEquals(1,calls);failed.failureWrites()
        assertFails{failed.feed(4,wire)};assertEquals(1,calls)
    }
    @Test fun reentrantCancellationDuringActualVideoConsumerPreventsSecondFrame() {
        lateinit var s:NearbyHiSightLifecycle;var calls=0
        s=hs(HiSightVideoConsumer{calls++;s.close();true});setup(s);s.connected(4)
        val wire=Vectors.section("video").jsonArray.first().jsonObject.getValue("stream").hex()
        assertFails{s.feed(4,wire+wire)};assertEquals(1,calls);assertFalse(s.active)
        assertTrue(s.failureWrites().isEmpty())
    }
}
