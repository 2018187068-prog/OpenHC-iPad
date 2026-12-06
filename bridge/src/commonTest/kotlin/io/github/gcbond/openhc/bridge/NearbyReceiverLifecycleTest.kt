package io.github.gcbond.openhc.bridge

import io.github.gcbond.openhc.bridge.auth.invoke
import io.github.gcbond.openhc.core.common.ByteWriter
import io.github.gcbond.openhc.core.common.codec.Crc16Arc
import io.github.gcbond.openhc.core.common.codec.Ea
import io.github.gcbond.openhc.core.common.identity.HostIdentity
import io.github.gcbond.openhc.core.nearby.*
import io.github.gcbond.openhc.core.dmsdp.audio.*
import kotlinx.serialization.json.*
import kotlin.test.*

class NearbyReceiverLifecycleTest {
    private val root=ByteArray(16)
    private val a=ByteArray(16){(0x10+it).toByte()}
    private val b=ByteArray(16){(0x20+it).toByte()}
    private val key=ByteArray(16){0x41}
    private fun deviceConfig(id:String="SYNTHETIC",display:NearbyReceiverDisplayBinding?=null)=NearbyReceiverDeviceConfig(
        HostIdentity("A1B2C3","D4","Synthetic","Synthetic"),id,"A0:B1:C2:D3:E4:F5","127.0.0.1","127.0.0.1",display)
    private fun bridge(configured:Boolean=false,media:Boolean=false,
                       consumer:HiSightVideoConsumer=HiSightVideoConsumer{true},
                       display:NearbyReceiverDisplayBinding?=null,
                       speaker:SpeakerEndpointConfig?=null, touch:Boolean=false,
                       playback: ((NearbyTcpControlBridge) -> Unit)? = null):NearbyTcpControlBridge {
        val s=NearbyTcpControlBridge("SYNTHETIC",root,a,b)
        if(media || display!=null)assertTrue(s.configureHiSight(display?.profile ?: io.github.gcbond.openhc.core.hisight.HiSightConfig(1280,720,1280,720,30,160,touchInput=touch),display?.consumer ?: consumer))
        if(configured)assertTrue(s.configureReceiver(deviceConfig(display=display)))
        if(speaker!=null) assertTrue(s.configureSpeaker(speaker))
        playback?.invoke(s)
        s.start(7,9,50000,1,key)
        s.feed(7,9,encrypted(0,ByteWriter().tlv(2,byteArrayOf(2)).tlv(4,byteArrayOf(0x53))
            .tlv(6,byteArrayOf(1)).toByteArray()),2)
        return s
    }
    private fun encrypted(type:Int,data:ByteArray)=NearbyFrameCipher(root,a,b).let {
        try{it.seal(type,data,ByteArray(8){0x51}).encode()}finally{it.close()}
    }
    private fun request(channel:Int=3,business:Int=20,tag:String="DMSDP",protocol:Int=1,outer:Int=4)=encrypted(outer,encodeTlv(3,
        SocketMessages.encodeRequest(SocketMessages.Request(channel,business,tag.encodeToByteArray(),protocol,null))))
    private fun negotiation():ByteArray {
        val head=byteArrayOf(0x7f,0x81.toByte(),0x90.toByte())+ByteArray(16)
        val crc=Crc16Arc.compute(head);return head+byteArrayOf(crc.toByte(),(crc ushr 8).toByte())
    }
    private fun frame(data:ByteArray):ByteArray=byteArrayOf(0,(data.size ushr 8).toByte(),data.size.toByte())+data
    private fun setup(configured:Boolean=false,media:Boolean=false,
                      consumer:HiSightVideoConsumer=HiSightVideoConsumer{true},
                      display:NearbyReceiverDisplayBinding?=null,
                      speaker:SpeakerEndpointConfig?=null, touch:Boolean=false,
                       playback: ((NearbyTcpControlBridge) -> Unit)? = null):NearbyTcpControlBridge {
        val s=bridge(configured,media,consumer,display,speaker,touch,playback);assertEquals("DMSDP_LISTEN",s.feed(7,9,request(),3).single().kind)
        s.listenerReady(7,9,1,1234,3);s.endpointConnected(7,9,1,3)
        assertEquals(2,s.endpointData(7,9,1,negotiation(),3).single().channel)
        s.listenerReady(7,9,2,2345,3);return s
    }
    private fun select(udp:String="0")=frame("SET_PARAMETER * DMSDP/1.0\r\nCSeq: 2\r\nCryptoVer: 1\r\nCryptoSwitch: 222\r\nCryptoAlg: aes128-ctr\r\nUdpKA: $udp\r\n\r\n".encodeToByteArray())
    private fun deviceReady(configured:Boolean=true,media:Boolean=false,
                            consumer:HiSightVideoConsumer=HiSightVideoConsumer{true},
                            display:NearbyReceiverDisplayBinding?=null,
                            speaker:SpeakerEndpointConfig?=null, touch:Boolean=false,
                       playback: ((NearbyTcpControlBridge) -> Unit)? = null)=setup(configured,media,consumer,display,speaker,touch,playback).also{
        it.endpointConnected(7,9,2,3);it.endpointData(7,9,2,select(),4)
    }
    private fun cipherFeed(s:NearbyTcpControlBridge,bytes:ByteArray):List<Fe35ControlBridgeEvent> {
        return s.endpointData(7,9,2,cipherFrame(bytes),5)
    }
    private fun cipherFrame(bytes:ByteArray):ByteArray {
        val iv=ByteArray(16){0x62};val data=iv+assertNotNull(invoke(14,key=key,a=iv,c=bytes,size=bytes.size))
        return byteArrayOf(0xab.toByte(),(data.size ushr 8).toByte(),data.size.toByte())+data
    }
    private fun open(event:Fe35ControlBridgeEvent):ByteArray {
        val raw=assertNotNull(event.frame);assertEquals(0xab,raw[0].toInt() and 255)
        return assertNotNull(invoke(14,key=key,a=raw.copyOfRange(3,19),c=raw.copyOfRange(19,raw.size),size=raw.size-19))
    }
    private fun command(n:Int,body:ByteArray)=NearbyDeviceRecords.encode(3,-1,Ea.encode(n)+body)
    private fun info(id:String="PHONE")=buildJsonObject{put("deviceId",id);put("deviceType",3)}.toString().encodeToByteArray()

    @Test fun exactResourceRequestWaitsForActualReadyAndRepeatsSamePort() {
        val s=bridge()
        assertEquals(listOf("DMSDP_LISTEN"),s.feed(7,9,request(),3).map{it.kind})
        assertTrue(s.feed(7,9,request(outer=2),3).isEmpty())
        val replies=s.listenerReady(7,9,1,1234,3);assertEquals(2,replies.size)
        val cipher=NearbyFrameCipher(root,a,b)
        for((i,event) in replies.withIndex()) {
            val decoder=NearbyFrameDecoder();decoder.feed(assertNotNull(event.frame));val f=assertNotNull(decoder.next())
            assertEquals(if(i==0)4 else 2,f.outerType)
            val r=SocketMessages.parseResponse(Tlv.parseAll(cipher.open(f)).single().value)
            assertEquals(listOf(0,1234,3,20,1),listOf(r.status,r.port,r.channel,r.businessId,r.protocol))
            assertContentEquals("DMSDP".encodeToByteArray(),r.tag)
        }
        assertEquals("SEND_FRAME",s.feed(7,9,request(),3).single().kind)
        cipher.close();s.close()
    }
    @Test fun wrongBusinessChannelTagAndProtocolNeverOpenListener() {
        for(req in listOf(request(channel=6),request(business=19),request(tag="dmsdp"),request(protocol=0))) {
            val s=bridge();assertEquals(listOf("SEND_FRAME","SOCKET_REQUEST_REJECTED"),s.feed(7,9,req,3).map{it.kind});s.close()
        }
    }
    @Test fun pendingControlEofFailsButAnsweredListenerKeepsOriginalPrivateKey() {
        val early=bridge();early.feed(7,9,request(),3)
        assertEquals("TCP_REJECTED",early.controlClosed(7,9,3).single().kind);assertFalse(early.hasPrivateKey)
        val s=bridge();s.feed(7,9,request(),3);s.listenerReady(7,9,1,1234,3)
        assertEquals("TCP_CONTROL_DETACHED",s.controlClosed(7,9,3).single().kind);assertTrue(s.hasPrivateKey)
        assertEquals("TCP_REJECTED",s.tick(7,9,50000).single().kind);assertFalse(s.hasPrivateKey)
    }
    @Test fun sessionFragmentsAndCoalescingWaitForSecondActualListener() {
        val s=bridge();s.feed(7,9,request(),3);s.listenerReady(7,9,1,1234,3);s.endpointConnected(7,9,1,3)
        val out=(negotiation()+negotiation()).flatMap{s.endpointData(7,9,1,byteArrayOf(it),3)}
        assertEquals(listOf("DMSDP_LISTEN"),out.map{it.kind})
        val replies=s.listenerReady(7,9,2,2345,3);assertEquals(2,replies.size)
        val expected=negotiation().also {it[4]=9;it[5]=0x29;val crc=Crc16Arc.compute(it,0,it.size-2);it[it.size-2]=crc.toByte();it[it.size-1]=(crc ushr 8).toByte()}
        replies.forEach{assertContentEquals(expected,it.frame)}
        assertTrue(s.endpointClosed(7,9,1,3).isEmpty())
        assertEquals("DMSDP_WRITE",s.endpointConnected(7,9,2,3).single().kind);s.close()
    }
    @Test fun malformedCrcDuplicateAndSessionPartialEofRevoke() {
        for(mode in 0..2) {
            val s=setup()
            val out=when(mode) {
                0->s.endpointData(7,9,1,negotiation().also{it[it.lastIndex]=(it.last().toInt() xor 1).toByte()},3)
                1->s.endpointConnected(7,9,1,3)
                else->{s.endpointData(7,9,1,byteArrayOf(0x7f),3);s.endpointClosed(7,9,1,3)}
            }
            assertEquals("TCP_REJECTED",out.single().kind);assertFalse(s.hasPrivateKey)
        }
    }
    @Test fun cryptoPlainAckThenEncryptedTcpKeepAliveAndNoMediaClaim() {
        val s=setup();val options=assertNotNull(s.endpointConnected(7,9,2,3).single().frame)
        assertEquals(0,options[0].toInt());assertTrue(options.decodeToString().contains("UdpKA: 0"))
        val events=select().flatMap{s.endpointData(7,9,2,byteArrayOf(it),4)}
        assertEquals(listOf("DMSDP_WRITE","DMSDP_ENCRYPTED"),events.map{it.kind})
        assertEquals(0,assertNotNull(events[0].frame)[0].toInt())
        val text="GET_PARAMETER * DMSDP/1.0\r\nCSeq: 3\r\n\r\n".encodeToByteArray();val iv=ByteArray(16){0x51}
        val cipher=assertNotNull(invoke(14,key=key,a=iv,c=text,size=text.size))
        val raw=byteArrayOf(0xab.toByte(),0,(iv.size+cipher.size).toByte())+iv+cipher
        assertTrue(s.endpointData(7,9,2,raw,5).isEmpty())
        val reply=assertNotNull(s.tick(7,9,1004).single().frame);assertEquals(0xab,reply[0].toInt() and 255)
        val decoded=invoke(14,key=key,a=reply.copyOfRange(3,19),c=reply.copyOfRange(19,reply.size),size=reply.size-19)
        assertTrue(assertNotNull(decoded).decodeToString().startsWith("GET_PARAMETER * DMSDP/1.0"))
        assertEquals("TCP_REJECTED",s.endpointClosed(7,9,2,1004).single().kind);assertFalse(s.hasPrivateKey)
    }
    @Test fun ctrMatchesIndependentNistSp80038aF5Vector() {
        fun hex(s:String)=s.chunked(2).map{it.toInt(16).toByte()}.toByteArray()
        val result=invoke(14,key=hex("2b7e151628aed2a6abf7158809cf4f3c"),a=hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
            c=hex("6bc1bee22e409f96e93d7e117393172a"),size=16)
        assertContentEquals(hex("874d6191b620e3261bef6864990db6ce"),result)
    }
    @Test fun coalescedSelectionAndCiphertextSwitchBetweenFrames() {
        val s=setup();s.endpointConnected(7,9,2,3)
        val iv=ByteArray(16){0x33}
        val text="GET_PARAMETER * DMSDP/1.0\r\nCSeq: 3\r\n\r\n".encodeToByteArray()
        val cipher=assertNotNull(invoke(14,key=key,a=iv,c=text,size=text.size))
        val data=select()+byteArrayOf(0xab.toByte(),0,(iv.size+cipher.size).toByte())+iv+cipher
        assertEquals(listOf("DMSDP_WRITE","DMSDP_ENCRYPTED"),s.endpointData(7,9,2,data,4).map{it.kind})
        assertEquals("DMSDP_WRITE",s.tick(7,9,1004).single().kind)
        s.close()
    }
    @Test fun tenMissedKeepAliveRoundsTerminateWithoutExtendingOwner() {
        val s=setup();s.endpointConnected(7,9,2,3);s.endpointData(7,9,2,select(),4)
        repeat(9){assertTrue(s.tick(7,9,1004+it*1000L).isEmpty())}
        assertEquals("TCP_REJECTED",s.tick(7,9,10004).single().kind)
        assertFalse(s.hasPrivateKey)
    }
    @Test fun ctrMatchesIndependentCounterCarryVector() {
        fun hex(s:String)=s.chunked(2).map{it.toInt(16).toByte()}.toByteArray()
        val result=invoke(14,key=ByteArray(16),a=ByteArray(16){0xff.toByte()},c=ByteArray(32),size=32)
        assertContentEquals(hex("3f5b8cc9ea855a0afa7347d23e8d664e66e94bd4ef8a2c3b884cfa59ca342b2e"),result)
    }
    @Test fun originalOwnerMismatchAndCancellationCannotReauthorizeEndpoint() {
        val s=setup();assertEquals("TCP_REJECTED",s.endpointConnected(8,9,2,3).single().kind)
        assertFalse(s.hasPrivateKey);assertEquals("TCP_REJECTED",s.listenerReady(7,9,2,9999,4).single().kind)
        val cancelled=setup();cancelled.close();assertEquals("TCP_REJECTED",cancelled.endpointConnected(7,9,2,3).single().kind)
    }
    @Test fun unsupportedUdpAndMalformedCryptoCannotAcknowledgeOrRetainKey() {
        for(data in listOf(select("1"),
                frame("SET_PARAMETER * DMSDP/1.0\r\nCSeq: 1\r\nCSeq: 2\r\n\r\n".encodeToByteArray()),
                byteArrayOf(0xab.toByte(),0,1,0))) {
            val s=setup();s.endpointConnected(7,9,2,3)
            assertEquals("TCP_REJECTED",s.endpointData(7,9,2,data,4).single().kind);assertFalse(s.hasPrivateKey)
        }
    }
    @Test fun capabilityBoundaryAndPendingFloodCloseWithoutClaimingMedia() {
        val s=setup();s.endpointConnected(7,9,2,3);s.endpointData(7,9,2,select(),4)
        val iv=ByteArray(16){0x31};val record=byteArrayOf(0x24,0,0,0,1,0,0,0,0,0,0)
        val cipher=assertNotNull(invoke(14,key=key,a=iv,c=record,size=record.size))
        val out=s.endpointData(7,9,2,byteArrayOf(0xab.toByte(),0,(16+cipher.size).toByte())+iv+cipher,5)
        assertEquals(listOf("DMSDP_CAPABILITY_REQUIRED"),out.map{it.kind});assertFalse(s.hasPrivateKey)
        val flood=bridge();repeat(8){flood.feed(7,9,request(),3)}
        assertEquals("TCP_REJECTED",flood.feed(7,9,request(),3).single().kind);assertFalse(flood.hasPrivateKey)
    }
    @Test fun recordWireUsesUnsignedModuleSignedTypeAndExactLengths() {
        val wire=byteArrayOf(0x24,0,0,0,3,-1,-1,-1,-1,0,1,0xe5.toByte())
        val r=NearbyDeviceRecords.parse(wire).single()
        assertEquals(3L,r.module);assertEquals(-1,r.type);assertContentEquals(byteArrayOf(0xe5.toByte()),r.data)
        assertContentEquals(wire,NearbyDeviceRecords.encode(3,-1,r.data))
        assertEquals(2,NearbyDeviceRecords.parse(wire+wire).size)
        for(bad in listOf(wire.copyOf(11),wire.copyOf(5),wire+byteArrayOf(0),wire.copyOf().also{it[0]=0}))
            assertFails{NearbyDeviceRecords.parse(bad)}
    }
    @Test fun receiverConfigIsOneShotSameIdentityAndRedacted() {
        val s=NearbyTcpControlBridge("SYNTHETIC",root,a,b)
        assertFalse(s.configureReceiver(deviceConfig("OTHER")))
        assertTrue(s.configureReceiver(deviceConfig()));assertFalse(s.configureReceiver(deviceConfig()))
        s.start(7,9,50000,1,key);assertFalse(s.configureReceiver(deviceConfig()));s.close()
        assertEquals("NearbyReceiverDeviceConfig(redacted; services=0)",deviceConfig().toString())
    }
    @Test fun device101RepliesOnceWithActualConfigurationAndNoMediaProperties() {
        val s=deviceReady();val first=cipherFeed(s,command(101,info()))
        assertEquals(listOf("DMSDP_WRITE","DMSDP_PEER_DEVICE_INFO"),first.map{it.kind})
        val r=NearbyDeviceRecords.parse(open(first[0])).single();val(cmd,at)=NearbyDeviceRecords.ea(r.data,0)
        assertEquals(101,cmd);val obj=Json.parseToJsonElement(r.data.copyOfRange(at,r.data.size).decodeToString()).jsonObject
        assertEquals(deviceConfig().deviceObject(),obj)
        assertEquals(setOf("2003"),obj.getValue("properties").jsonObject.keys)
        assertEquals(listOf("DMSDP_PEER_DEVICE_INFO"),cipherFeed(s,command(101,info())).map{it.kind});s.close()
    }
    @Test fun changedPeerIdentityAndMissingLocalConfigRevokeRatherThanEcho() {
        val s=deviceReady();cipherFeed(s,command(101,info()))
        assertEquals("TCP_REJECTED",cipherFeed(s,command(101,info("OTHER"))).single().kind);assertFalse(s.hasPrivateKey)
        val missing=deviceReady(false)
        assertEquals("DMSDP_CONFIG_REQUIRED",cipherFeed(missing,command(101,info())).single().kind);assertFalse(missing.hasPrivateKey)
    }
    @Test fun peerServiceCommandsAreValidatedButNoUnsupportedServiceIsAdvertised() {
        val s=deviceReady();val service=buildJsonObject{
            put("deviceId","PHONE");put("deviceName","Synthetic");put("serviceId","peer1");put("serviceType",8)
            put("properties",buildJsonObject{});put("status",buildJsonObject{})
        }.toString().encodeToByteArray()
        val data=command(102,service)+command(103,byteArrayOf(0,0,0,0xca.toByte())+service)+
            command(104,byteArrayOf(-1,-1,-1,-1))+command(105,byteArrayOf(0,0,0,1))
        assertEquals(listOf("DMSDP_PEER_SERVICE_INFO","DMSDP_SERVICE_STATUS","DMSDP_SERVICES_EMPTY","DMSDP_DISCONNECT_NOTIFIED"),
            cipherFeed(s,data).map{it.kind});assertTrue(s.hasPrivateKey);s.close()
    }
    @Test fun command104AdvertisesOnlyExplicitBoundDisplayAndUsesPinned102Shape() {
        val default=deviceReady()
        cipherFeed(default,command(101,info())) // establish peer so absence of display config is decisive
        val none=cipherFeed(default,command(104,byteArrayOf(0,0,0,8)))
        assertEquals(listOf("DMSDP_SERVICES_EMPTY"),none.map{it.kind})
        default.close()

        val consumer=HiSightVideoConsumer{true}
        val profile=io.github.gcbond.openhc.core.hisight.HiSightConfig(1280,720,1280,720,30,160)
        val binding=NearbyReceiverDisplayBinding(profile,1.5,consumer)
        val configured=deviceReady(configured=true,display=binding)
        assertEquals(listOf("DMSDP_WRITE","DMSDP_PEER_DEVICE_INFO"),cipherFeed(configured,command(101,info())).map{it.kind})
        val response=cipherFeed(configured,command(104,byteArrayOf(0,0,0,8)))
        assertEquals(listOf("DMSDP_WRITE","DMSDP_SERVICES_SENT"),response.map{it.kind})
        val record=NearbyDeviceRecords.parse(open(response.first())).single()
        val(command,at)=NearbyDeviceRecords.ea(record.data,0)
        assertEquals(102,command)
        val service=Json.parseToJsonElement(record.data.copyOfRange(at,record.data.size).decodeToString()).jsonObject
        assertEquals("SYNTHETIC",service.getValue("deviceId").jsonPrimitive.content)
        assertEquals("Synthetic",service.getValue("deviceName").jsonPrimitive.content)
        assertEquals(8,service.getValue("serviceType").jsonPrimitive.int)
        assertEquals("display1",service.getValue("serviceId").jsonPrimitive.content)
        assertEquals(buildJsonObject{put("4001",1.5);put("1009",1280);put("1010",720)},service.getValue("properties").jsonObject)
        assertEquals(JsonObject(emptyMap()),service.getValue("status").jsonObject)
        assertFalse(response.any{it.kind.contains("READY") || it.kind.contains("PROJECTION")})
        val masked=cipherFeed(configured,command(104,byteArrayOf(0,0,0,4)))
        assertEquals(listOf("DMSDP_SERVICES_EMPTY"),masked.map{it.kind})
        configured.close()
    }
    @Test fun displayDeclarationRequiresSameExplicitHiSightProfileAndConsumer() {
        val profile=io.github.gcbond.openhc.core.hisight.HiSightConfig(1280,720,1280,720,30,160)
        val first=HiSightVideoConsumer{true};val other=HiSightVideoConsumer{true}
        val s=NearbyTcpControlBridge("SYNTHETIC",root,a,b)
        val binding=NearbyReceiverDisplayBinding(profile,1.5,first)
        assertFalse(s.configureReceiver(deviceConfig(display=binding)))
        assertTrue(s.configureHiSight(profile,other))
        assertFalse(s.configureReceiver(deviceConfig(display=binding)))
        assertTrue(s.configureReceiver(deviceConfig()))
        s.close()
    }
    @Test fun malformedDeviceJsonUtf8AndRecordLengthsFailClosed() {
        val badJson=listOf(byteArrayOf(0xff.toByte()),"[]".encodeToByteArray(),"{".encodeToByteArray(),
            buildJsonObject{put("deviceId","PHONE");put("deviceType","3")}.toString().encodeToByteArray())
        for(bytes in badJson) {val s=deviceReady();assertEquals("TCP_REJECTED",cipherFeed(s,command(101,bytes)).single().kind);assertFalse(s.hasPrivateKey)}
        for(n in listOf(103,104,105)) {val s=deviceReady();assertEquals("TCP_REJECTED",cipherFeed(s,command(n,byteArrayOf(0))).single().kind);assertFalse(s.hasPrivateKey)}
    }
    @Test fun timeSyncRespondsInExistingCipherWithoutNewAuthorityOrMediaClaim() {
        val s=deviceReady();val bytes="SET_PARAMETER * DMSDP/1.0\r\nTimeServerPort: 1234\r\nTimeUsHigh: 1\r\nTimeUsLow: -1\r\nCSeq: 8\r\n\r\n".encodeToByteArray()
        val result=cipherFeed(s,bytes);assertEquals(listOf("DMSDP_WRITE","DMSDP_TIME_SYNC_ACKED"),result.map{it.kind})
        assertEquals("DMSDP/1.0 200 OK\r\nCSeq: 8\r\n\r\n",open(result[0]).decodeToString())
        assertEquals("TCP_REJECTED",s.tick(7,9,50000).single().kind);assertFalse(s.hasPrivateKey)
    }
    @Test fun displayPortReachesExplicitHiSightBoundaryWithoutFakeReadiness() {
        val s=deviceReady();val request=NearbyDeviceRecords.encode(5,-1,Ea.encode(101)+Ea.encode(7236))
        val event=cipherFeed(s,request).single();assertEquals("DMSDP_HISIGHT_REQUIRED",event.kind);assertEquals(7236,event.channel);assertFalse(s.hasPrivateKey)
        for(data in listOf(Ea.encode(101),Ea.encode(101)+Ea.encode(0),Ea.encode(101)+Ea.encode(70000),Ea.encode(101)+Ea.encode(1)+byteArrayOf(0))) {
            val malformed=deviceReady();assertEquals("TCP_REJECTED",cipherFeed(malformed,NearbyDeviceRecords.encode(5,-1,data)).single().kind);assertFalse(malformed.hasPrivateKey)
        }
    }
    @Test fun terminalBoundaryStopsCoalescedRecordsAndControlFrames() {
        val boundary=NearbyDeviceRecords.encode(5,-1,Ea.encode(101)+Ea.encode(7236))
        val later=command(101,info())
        for(bytes in listOf(cipherFrame(boundary+later),cipherFrame(boundary)+cipherFrame(later))) {
            val s=deviceReady()
            assertEquals(listOf("DMSDP_HISIGHT_REQUIRED"),s.endpointData(7,9,2,bytes,5).map{it.kind})
            assertFalse(s.hasPrivateKey)
        }
    }
    @Test fun configuredMediaPortUsesOriginalPrivateKeyAndOwnerUntilOriginalExpiry() {
        val s=deviceReady(media=true)
        val port=NearbyDeviceRecords.encode(5,-1,Ea.encode(101)+Ea.encode(7236))
        val out=cipherFeed(s,port);assertEquals(listOf("HISIGHT_CONNECT"),out.map{it.kind})
        assertEquals(3,out.single().channel);assertEquals(7236,out.single().byteCount);assertTrue(s.hasPrivateKey)
        assertTrue(cipherFeed(s,port).isEmpty())
        val announce=s.endpointConnected(7,9,3,5).single();assertEquals("HISIGHT_WRITE",announce.kind)
        assertTrue(assertNotNull(announce.frame).copyOfRange(4,assertNotNull(announce.frame).size).decodeToString().startsWith("ANNOUNCE * RTSP/1.0"))
        assertEquals("TCP_REJECTED",s.endpointData(7,9,3,byteArrayOf(0),50000).single().kind);assertFalse(s.hasPrivateKey)
    }
    @Test fun mediaWrongOwnerStopAndMalformedControlNeverRetainKeyOrAcceptLateData() {
        for(mode in 0..3) {
            val s=deviceReady(media=true);cipherFeed(s,NearbyDeviceRecords.encode(5,-1,Ea.encode(101)+Ea.encode(7236)))
            val out=when(mode) {
                0->s.endpointConnected(8,9,3,5)
                1->s.endpointConnected(7,10,3,5)
                2->{s.close();s.endpointConnected(7,9,3,5)}
                else->{s.endpointConnected(7,9,3,5);s.endpointData(7,9,3,byteArrayOf(-1,-1,-1,-1),6)}
            }
            assertEquals("TCP_REJECTED",out.single().kind);assertFalse(s.hasPrivateKey)
            assertEquals("TCP_REJECTED",s.endpointData(7,9,4,byteArrayOf(0),7).single().kind)
        }
    }
    @Test fun changedMediaPortRevokesAndDmsdpCoalescedRecordsStillRunInOrder() {
        val s=deviceReady(media=true)
        val port=NearbyDeviceRecords.encode(5,-1,Ea.encode(101)+Ea.encode(7236))
        assertEquals(listOf("HISIGHT_CONNECT","DMSDP_PEER_SERVICE_INFO"),cipherFeed(s,port+command(102,
            "{\"deviceId\":\"PHONE\",\"serviceId\":\"peer\",\"serviceType\":8}".encodeToByteArray())).map{it.kind})
        assertEquals("TCP_REJECTED",cipherFeed(s,NearbyDeviceRecords.encode(5,-1,Ea.encode(101)+Ea.encode(7237))).single().kind)
        assertFalse(s.hasPrivateKey)
    }
    @Test fun authorizedFailureKeepsPriorHiSightReplyButRevokesOriginalKey() {
        val s=deviceReady(media=true)
        cipherFeed(s,NearbyDeviceRecords.encode(5,-1,Ea.encode(101)+Ea.encode(7236)))
        s.endpointConnected(7,9,3,5)
        val text=io.github.gcbond.openhc.core.hisight.control.RtspTemplates.ANNOUNCE.replace("CSeq: 1","CSeq: 10")
        val wire=io.github.gcbond.openhc.core.hisight.control.ControlFraming.encode(text.encodeToByteArray())
        val out=s.endpointData(7,9,3,wire+byteArrayOf(-1,-1,-1,-1),6)
        assertEquals(listOf("HISIGHT_WRITE","HISIGHT_WRITE","TCP_REJECTED"),out.map{it.kind})
        assertFalse(s.hasPrivateKey)
        assertEquals("TCP_REJECTED",s.endpointConnected(7,9,4,7).single().kind)
    }
    @Test fun mediaActiveDmsdpEofStopsKeepaliveAndRejectsLateControlBytes() {
        val s=deviceReady(media=true)
        cipherFeed(s,NearbyDeviceRecords.encode(5,-1,Ea.encode(101)+Ea.encode(7236)))
        assertTrue(s.endpointClosed(7,9,2,6).isEmpty());assertTrue(s.hasPrivateKey)
        assertTrue(s.tick(7,9,10000).isEmpty())
        assertEquals("TCP_REJECTED",s.endpointData(7,9,2,cipherFrame(command(105,byteArrayOf(0,0,0,1))),10001).single().kind)
        assertFalse(s.hasPrivateKey)
    }
    @Test fun terminalDmsdpBatchDiscardsEarlierDeferredMediaConnect() {
        val s=deviceReady(media=true)
        val port=NearbyDeviceRecords.encode(5,-1,Ea.encode(101)+Ea.encode(7236))
        val unsupported=NearbyDeviceRecords.encode(99,-1,byteArrayOf(1))
        val out=cipherFeed(s,port+unsupported)
        assertEquals(listOf("DMSDP_CAPABILITY_REQUIRED"),out.map{it.kind})
        assertFalse(s.hasPrivateKey)
        assertEquals("TCP_REJECTED",s.endpointConnected(7,9,3,6).single().kind)
    }
    @Test fun terminalHiSightBatchKeepsRepliesButNeverAuthorizesVideoConnect() {
        val s=deviceReady(media=true)
        cipherFeed(s,NearbyDeviceRecords.encode(5,-1,Ea.encode(101)+Ea.encode(7236)))
        s.endpointConnected(7,9,3,5)
        val control=io.github.gcbond.openhc.core.hisight.control.ControlFraming
        val templates=io.github.gcbond.openhc.core.hisight.control.RtspTemplates
        s.endpointData(7,9,3,control.encode(templates.ANNOUNCE.replace("CSeq: 1","CSeq: 10").encodeToByteArray()),6)
        val crlf=byteArrayOf(13,10).decodeToString()
        fun encrypted(text:String):ByteArray {
            val iv=ByteArray(16){0x62};val plain=text.encodeToByteArray()
            return control.encode(iv+assertNotNull(invoke(14,key=key,a=iv,c=plain,size=plain.size)))
        }
        fun trigger(n:Int,name:String):ByteArray {
            val body="his_trigger_method: $name"+crlf
            return encrypted(listOf("SET_PARAMETER * RTSP/1.0","CSeq: $n","Content-Type: text/parameters",
                "Content-Length: "+body.length,"","").joinToString(crlf)+body)
        }
        s.endpointData(7,9,3,trigger(11,"SETUP"),7)
        val result=s.endpointData(7,9,3,encrypted(listOf("RTSP/1.0 200 OK","CSeq: 2",
            "Transport: RTP/AVP/TCP;server_port=8000","","").joinToString(crlf))+trigger(12,"TEARDOWN"),8)
        assertEquals(listOf("HISIGHT_NEGOTIATED","HISIGHT_WRITE","HISIGHT_WRITE","TCP_DISCONNECT"),result.map{it.kind})
        assertFalse(s.hasPrivateKey)
        assertEquals("TCP_REJECTED",s.endpointConnected(7,9,4,9).single().kind)
    }
    private fun playing(consumer:HiSightVideoConsumer, speaker: SpeakerEndpointConfig? = null,
                        touch:Boolean=false, negotiated:Boolean=false):NearbyTcpControlBridge {
        val s=deviceReady(media=true,consumer=consumer,speaker=speaker,touch=touch)
        if(touch) {
            // Match the Apple TCP fixture: Nearby bootstrap finishes before HiSight PLAY.
            assertEquals("TCP_CONTROL_DETACHED",s.controlClosed(7,9,4).single().kind)
            assertFalse(s.touchReady(7,9,4))
        }
        cipherFeed(s,NearbyDeviceRecords.encode(5,-1,Ea.encode(101)+Ea.encode(7236)))
        s.endpointConnected(7,9,3,5)
        val control=io.github.gcbond.openhc.core.hisight.control.ControlFraming
        val crlf=byteArrayOf(13,10).decodeToString()
        fun send(text:String,encrypted:Boolean=true):List<Fe35ControlBridgeEvent> {
            val plain=text.encodeToByteArray();val iv=ByteArray(16){0x62}
            val raw=if(encrypted)iv+assertNotNull(invoke(14,key=key,a=iv,c=plain,size=plain.size)) else plain
            return s.endpointData(7,9,3,control.encode(raw),6)
        }
        send(io.github.gcbond.openhc.core.hisight.control.RtspTemplates.ANNOUNCE.replace("CSeq: 1","CSeq: 10"),false)
        if(negotiated) {
            val selection="his_video_formats: codecs 1;width 640;height 360;fps 30"+crlf+
                "his_uibc_capability: input_category_list=GENERIC;generic_cap_list=left_point_down, left_point_up, left_move;"+crlf
            send(listOf("SET_PARAMETER * RTSP/1.0","CSeq: 12","Content-Type: text/parameters",
                "Content-Length: "+selection.length,"","").joinToString(crlf)+selection)
        }
        val body="his_trigger_method: SETUP"+crlf
        send(listOf("SET_PARAMETER * RTSP/1.0","CSeq: 11","Content-Type: text/parameters",
            "Content-Length: "+body.length,"","").joinToString(crlf)+body)
        assertEquals(listOf("HISIGHT_NEGOTIATED","HISIGHT_CONNECT"),send(listOf("RTSP/1.0 200 OK","CSeq: 2",
            "Transport: RTP/AVP/TCP;server_port=8000"+(if(touch || negotiated)";remotectl_port=8001" else ""),"","").joinToString(crlf)).map{it.kind})
        assertTrue(s.touch(7,9,0,0.5,0.5,6).isEmpty())
        val afterVideo=s.endpointConnected(7,9,4,6).single()
        if(touch || negotiated) {
            assertEquals("HISIGHT_CONNECT",afterVideo.kind);assertEquals(5,afterVideo.channel)
            assertEquals("HISIGHT_WRITE",s.endpointConnected(7,9,5,6).single().kind)
        } else assertEquals("HISIGHT_WRITE",afterVideo.kind)
        assertTrue(s.touch(7,9,0,0.5,0.5,6).isEmpty()) /* not PLAY acknowledged */
        assertEquals("HISIGHT_PLAY_ACCEPTED",send(listOf("RTSP/1.0 200 OK","CSeq: 3","","").joinToString(crlf)).single().kind)
        return s
    }
    /** Synthetic peer encryption for owner/callback ordering, not a cipher oracle. */
    private fun ownerVideoPacket():ByteArray {
        val iv=ByteArray(16){0x33};val plain=byteArrayOf(0,0,0,1,0x65,0x12)
        val cipher=assertNotNull(invoke(14,key=key,a=iv,c=plain,size=plain.size))
        val packet=ByteWriter().u8(0x80).u8(0xe0).u16Be(1).u32Be(90000).u32Be(0x12345678)
            .bytes(byteArrayOf(0,0,1,0xe0.toByte(),0,0,0x84.toByte(),0x80.toByte(),5,0x21,0,5,0xbf.toByte(),0x21))
            .bytes(iv).bytes(cipher).toByteArray()
        return ByteWriter().u32Be(packet.size.toLong()).bytes(packet).toByteArray()
    }
    @Test fun optedInTouchUsesOriginalAuthenticatedRemoteWriteAndGestureOrder() {
        val s=playing(HiSightVideoConsumer{true},touch=true,negotiated=true)
        assertTrue(s.touchReady(7,9,7))
        assertFalse(s.touchReady(8,9,7))
        assertFalse(s.touchReady(7,10,7))
        assertTrue(s.touchReady(7,9,7)) // readiness checks never advance or revoke the binding
        fun touch(action:Int,x:Double,y:Double):ByteArray {
            val event=s.touch(7,9,action,x,y,7).single()
            assertEquals("HISIGHT_WRITE",event.kind);assertEquals(5,event.channel)
            val wire=assertNotNull(event.frame)
            assertEquals(36,wire.size);assertContentEquals(byteArrayOf(0,0,0,36),wire.copyOf(4))
            val body=assertNotNull(invoke(14,key=key,a=wire.copyOfRange(4,20),c=wire.copyOfRange(20,36),size=16))
            assertContentEquals(ByteArray(6){0xff.toByte()},body.copyOf(6))
            return body.copyOfRange(6,16)
        }
        assertTrue(s.touch(7,9,2,0.5,0.5,7).isEmpty())
        assertContentEquals(byteArrayOf(0,0,7,1,0,1,64,0,90,0),touch(0,0.5,0.25))
        assertTrue(s.touch(7,9,0,0.5,0.5,7).isEmpty())
        assertContentEquals(byteArrayOf(1,0,7,1,0,1,64,0,90,0),touch(1,0.5,0.25))
        touch(0,0.0,0.0);assertTrue(s.touch(7,9,2,Double.NaN,0.5,7).isEmpty())
        assertContentEquals(byteArrayOf(2,0,7,1,0,2,127,1,103,0),touch(2,1.0,1.0))
        touch(1,1.0,1.0)
        assertTrue(s.touch(7,9,1,1.0,1.0,7).isEmpty())
        assertEquals("TCP_REJECTED",s.touch(8,9,0,0.5,0.5,8).single().kind)
        assertFalse(s.hasPrivateKey)
    }
    @Test fun touchRequiresSelectionAndNeverExtendsOriginalDeadline() {
        for((allow,selected) in listOf(false to false,false to true,true to false)) {
            val s=playing(HiSightVideoConsumer{true},touch=allow,negotiated=selected)
            assertFalse(s.touchReady(7,9,7))
            assertTrue(s.touch(7,9,0,0.5,0.5,7).isEmpty());s.close()
            assertEquals("TCP_REJECTED",s.touch(7,9,0,0.5,0.5,8).single().kind)
        }
        val s=playing(HiSightVideoConsumer{true},touch=true,negotiated=true)
        assertTrue(s.touchReady(7,9,49999))
        assertFalse(s.touchReady(7,9,50000))
        assertEquals("HISIGHT_WRITE",s.touch(7,9,0,0.5,0.5,49999).single().kind)
        assertFalse(s.touchReady(7,9,49998))
        assertEquals("TCP_REJECTED",s.touch(7,9,1,0.5,0.5,50000).single().kind)
        assertFalse(s.hasPrivateKey)
        val ended=playing(HiSightVideoConsumer{true},touch=true,negotiated=true)
        assertEquals("HISIGHT_WRITE",ended.touch(7,9,0,0.5,0.5,7).single().kind)
        assertEquals("TCP_DISCONNECT",ended.endpointClosed(7,9,5,8).last().kind)
        assertFalse(ended.touchReady(7,9,9))
        assertEquals("TCP_REJECTED",ended.touch(7,9,1,0.5,0.5,9).single().kind)
        assertFalse(ended.hasPrivateKey)
    }
    @Test fun originalAbsoluteDeadlineStillRevokesAfterPlayBeforeNextConsumer() {
        var calls=0
        val s=playing(HiSightVideoConsumer{calls++;assertEquals(90000L,it.pts90k);true})
        assertTrue(s.endpointData(7,9,4,ownerVideoPacket(),49999).isEmpty());assertEquals(1,calls)
        assertEquals("TCP_REJECTED",s.endpointData(7,9,4,ownerVideoPacket(),50000).single().kind)
        assertFalse(s.hasPrivateKey);assertEquals(1,calls)
        assertEquals("TCP_REJECTED",s.endpointConnected(7,9,5,50001).single().kind)
    }
    @Test fun originalBridgeReentrantCancellationRejectsRemainingCoalescedVideo() {
        lateinit var s:NearbyTcpControlBridge;var calls=0
        s=playing(HiSightVideoConsumer{calls++;s.close();true})
        val wire=ownerVideoPacket()
        assertEquals("TCP_REJECTED",s.endpointData(7,9,4,wire+wire,7).single().kind)
        assertEquals(1,calls);assertFalse(s.hasPrivateKey)
        assertEquals("TCP_REJECTED",s.endpointData(7,9,4,wire,8).single().kind)
        assertEquals(1,calls)
    }
    private fun speakerConfig(authority: SpeakerSocketAuthority, sink: (SpeakerFrame) -> Unit = {}) =
        SpeakerEndpointConfig(SpeakerReceiveProfile(FrameKind.LENGTH32, SpeakerCodec.PCM16,
            SpeakerPayload.BARE, 48_000, 2, true), authority, sink)

    private fun speakerTrigger(id: Int = 314, method: String = "OPTIONS", rate: Int = 48000): ByteArray {
        val body = "msdp_trigger_method: $method\r\n"
        return ("SET_PARAMETER * DMSDP/1.0\r\nCSeq: 21\r\nServiceID: speaker1\r\nServiceType: 3\r\n" +
            "DataSessionID: $id\r\nSimple: 1\r\nParaAudio: SampleRate=$rate;Format=16;ChannelNum=2;Codec=0\r\n" +
            "Content-Length: ${body.length}\r\n\r\n$body").encodeToByteArray()
    }

    private fun speakerReply(seq: Int, status: String = "200 OK", headers: String = "") =
        "DMSDP/1.0 $status\r\nCSeq: $seq\r\n$headers\r\n".encodeToByteArray()

    private fun openDmsdp(event: Fe35ControlBridgeEvent): String {
        val raw = assertNotNull(event.frame)
        assertEquals(0xab, raw[0].toInt() and 255)
        return assertNotNull(invoke(14, key = key, a = raw.copyOfRange(3, 19),
            c = raw.copyOfRange(19, raw.size), size = raw.size - 19)).decodeToString()
    }

    private fun startSpeaker(s: NearbyTcpControlBridge, now: Long = 5, complete: Boolean = true): Int {
        val trigger = s.endpointData(7, 9, 2, cipherFrame(speakerTrigger()), now)
        assertEquals(listOf("DMSDP_WRITE", "SPEAKER_LISTEN"), trigger.map { it.kind })
        assertTrue(openDmsdp(trigger.first()).contains("DataSessionID: 314\r\nCSeq: 21"))
        val ticket = trigger.last().byteCount
        assertTrue(s.takeSpeakerSetup(7, 9, ticket, now).isEmpty())
        assertEquals("SPEAKER_SETUP_READY", s.speakerListenerReady(7, 9, ticket, 3456, 101, now).single().kind)
        val setup = s.takeSpeakerSetup(7, 9, ticket, now).single()
        assertEquals("SPEAKER_SETUP", setup.kind)
        assertEquals(2, setup.channel)
        assertEquals(ticket, setup.byteCount)
        assertTrue(openDmsdp(setup).contains("CSeq: 2\r\n"))
        assertTrue(openDmsdp(setup).endsWith("TCP: 1\r\nCodec: 0\r\nTransport: RTP/AVP/UDP;unicast;client_port=3456--1\r\n\r\n"))
        if (complete) assertTrue(s.speakerSetupWrite(7, 9, ticket, complete = true, now = now).isEmpty())
        return ticket
    }

    private fun speakerPcm(bus: Int) = byteArrayOf(0, 0, 0, 16, 0x80.toByte(), 96, 0, 1,
        0, 0, 0, 0, 0, 0, 3, (232 + bus).toByte(), 0, 1, 0, 2)

    @Test fun speakerNeedsExplicitMatchedProfileAndListenerAuthority() {
        val missing = deviceReady()
        assertTrue(cipherFeed(missing, speakerTrigger()).isEmpty())
        assertTrue(missing.hasPrivateKey)
        missing.close()
        val denied = deviceReady(speaker = speakerConfig({ false }))
        assertTrue(cipherFeed(denied, speakerTrigger(rate = 44100)).isEmpty())
        assertTrue(cipherFeed(denied, speakerTrigger()).isEmpty())
        assertTrue(denied.takeSpeakerSetup(7, 9, 1, 5).isEmpty())
        denied.close()
        val granted = deviceReady(speaker = speakerConfig({ it.listener == null }))
        assertEquals("SPEAKER_LISTEN", cipherFeed(granted, speakerTrigger()).last().kind)
        assertEquals(listOf("SPEAKER_CLOSE", "SPEAKER_REJECT"),
            granted.speakerListenerReady(7, 9, 1, 3456, 101, 5).map { it.kind })
        assertTrue(granted.takeSpeakerSetup(7, 9, 1, 5).isEmpty())
        assertTrue(granted.hasPrivateKey)
        granted.close()
        val reserved = deviceReady(speaker = speakerConfig({ true }))
        for ((ticket, port) in listOf(1 to 1234, 2 to 2345)) {
            assertEquals(ticket, cipherFeed(reserved, speakerTrigger()).last().byteCount)
            assertEquals(listOf("SPEAKER_CLOSE", "SPEAKER_REJECT"),
                reserved.speakerListenerReady(7, 9, ticket, port, 101, 5).map { it.kind })
            assertTrue(reserved.takeSpeakerSetup(7, 9, ticket, 5).isEmpty())
        }
        reserved.close()
    }

    @Test fun exportedPcmPlaybackFeedsBorrowedSlicesAndRetiresOnSinkFailureOrEof() {
        for (mode in 0..2) {
            val frames = mutableListOf<ByteArray>()
            var granted = true
            val permission = object : NearbySpeakerPlaybackPermission {
                override fun permitsSpeakerAdvertisement(generation: Long, connection: Long, deadlineMillis: Long) =
                    granted && generation == 7L && connection == 9L && deadlineMillis == 50000L
                override fun permitsSpeakerPlayback(generation: Long, connection: Long, deadlineMillis: Long,
                    ticket: Int, dataSessionId: String, port: Int, listener: Long, accepted: Long): Boolean =
                    granted && generation == 7L && connection == 9L && deadlineMillis == 50000L &&
                        ticket == 1 && dataSessionId == "314" &&
                        (port == 0 && listener == 0L && accepted == 0L ||
                            port == 3456 && listener == 101L && accepted in listOf(0L, 102L))
            }
            val s = deviceReady(playback = { bridge ->
                assertTrue(bridge.configureSpeakerPlayback(permission, NearbySpeakerPcmConsumer { g, t, lane, nav, bytes, offset, length ->
                    assertEquals(7L, g); assertEquals(1, t); assertEquals(1008L, lane); assertFalse(nav)
                    frames += bytes.copyOfRange(offset, offset + length)
                    mode != 1
                }))
                assertFalse(bridge.configureSpeakerSetup(object : NearbySpeakerSetupPermission {
                    override fun permitsSpeakerSetup(generation: Long, connection: Long, deadlineMillis: Long,
                        ticket: Int, dataSessionId: String, port: Int, listener: Long) = true
                }))
            })
            val speakerMask = command(104, byteArrayOf(0,0,0,4))
            assertEquals("DMSDP_SERVICES_EMPTY", cipherFeed(s, speakerMask).single().kind)
            assertTrue(cipherFeed(s, speakerTrigger()).isEmpty())
            cipherFeed(s, command(101,info()))
            granted = false
            assertEquals("DMSDP_SERVICES_EMPTY", cipherFeed(s, speakerMask).single().kind)
            granted = true
            val reply = cipherFeed(s, speakerMask)
            assertEquals(listOf("DMSDP_WRITE", "DMSDP_SERVICES_SENT"), reply.map { it.kind })
            val record = NearbyDeviceRecords.parse(open(reply.first())).single()
            val (command, at) = NearbyDeviceRecords.ea(record.data, 0)
            assertEquals(102, command)
            val service = Json.parseToJsonElement(record.data.copyOfRange(at,record.data.size).decodeToString()).jsonObject
            assertEquals("speaker1", service.getValue("serviceId").jsonPrimitive.content)
            assertEquals(4, service.getValue("serviceType").jsonPrimitive.int)
            val profile = service.getValue("properties").jsonObject.getValue("2102").jsonPrimitive.content
            assertEquals("""{"codecs":[1],"currentVolume":{"a":false},"extendInfo":{},"profiles":[{"sampleRate":48000,"channel":12,"format":1}],"soundEffect":0}""", profile)
            assertTrue(cipherFeed(s, NearbyDeviceRecords.encode(4, 1, byteArrayOf('1'.code.toByte()))).isEmpty())
            val ticket = startSpeaker(s)
            assertFalse(s.speakerPlaybackReady(7, 9, ticket, 5))
            assertTrue(cipherFeed(s, speakerReply(2)).isEmpty())
            assertTrue(s.speakerPlaybackReady(7, 9, ticket, 5))
            assertFalse(s.speakerPlaybackReady(8, 9, ticket, 5))
            assertEquals("SPEAKER_ACCEPTED", s.speakerPlaybackAccepted(7, 9, ticket, 101, 102, 5).single().kind)
            val wire = speakerPcm(8)
            assertTrue(s.speakerPlaybackData(7, 9, ticket, 102, wire.copyOfRange(0, 7), 5).isEmpty())
            val result = s.speakerPlaybackData(7, 9, ticket, 102, wire.copyOfRange(7, wire.size), 5)
            assertEquals(1, frames.size)
            assertContentEquals(byteArrayOf(0, 1, 0, 2), frames.single())
            if (mode == 1) assertEquals("SPEAKER_CLOSE", result.single().kind)
            else {
                assertTrue(result.isEmpty())
                if (mode == 0) assertEquals("SPEAKER_CLOSE", s.speakerPlaybackEof(7, 9, ticket, 102, 5).single().kind)
                else {
                    granted = false
                    assertEquals("SPEAKER_CLOSE", s.speakerPlaybackData(7, 9, ticket, 102, wire, 5).single().kind)
                }
            }
            assertEquals("SPEAKER_REJECT", s.speakerPlaybackEof(7, 9, ticket, 102, 5).single().kind)
            assertEquals(1, frames.size)
            assertTrue(s.hasPrivateKey)
            s.close(); assertFalse(s.hasPrivateKey)
        }
    }

    @Test fun speakerRequiresMatchingReplyAndSameOwnerSocketBeforeDelivering() {
        val routes = mutableListOf<AudioRoute>()
        val consumed = mutableListOf<ByteArray>()
        val s = deviceReady(speaker = speakerConfig({ b ->
            b.generation == 7L && b.controlConnection == 9L && b.ticket == 1 &&
                b.dataSessionId == "314" && b.listener == 101L && b.port == 3456 && b.accepted in listOf(null, 102L) ||
                b.generation == 7L && b.controlConnection == 9L && b.ticket == 1 && b.dataSessionId == "314" &&
                b.listener == null && b.port == null && b.accepted == null
        }) { frame ->
            routes += frame.route
            consumed += frame.data.copyOfRange(frame.offset, frame.offset + frame.length)
        })
        val ticket = startSpeaker(s, complete = false)
        assertEquals(listOf("DMSDP_WRITE"), cipherFeed(s, speakerTrigger()).map { it.kind })
        assertTrue(s.takeSpeakerSetup(7, 9, ticket, 5).isEmpty())
        fun rejects(g: Long = 7, listener: Long = 101, accepted: Long = 102) =
            assertEquals("SPEAKER_REJECT", s.speakerAccepted(g, 9, ticket, listener, accepted, 5).single().kind)
        rejects()
        assertTrue(cipherFeed(s, speakerReply(2)).isEmpty())
        rejects()
        assertEquals("SPEAKER_WRITE_ALLOWED", s.speakerSetupWrite(7, 9, ticket, complete = false, now = 5).single().kind)
        assertTrue(s.speakerSetupWrite(7, 9, ticket, complete = true, now = 5).isEmpty())
        assertTrue(cipherFeed(s, speakerReply(3)).isEmpty())
        rejects()
        assertTrue(cipherFeed(s, speakerReply(2, headers = "Transport: RTP/AVP/UDP;unicast;client_port=3457--1\r\n")).isEmpty())
        rejects()
        assertTrue(cipherFeed(s, speakerReply(2, headers = "DataSessionID: 315\r\n")).isEmpty())
        rejects()
        assertTrue(cipherFeed(s, speakerReply(2)).isEmpty())
        rejects(g = 8); rejects(listener = 103); rejects(accepted = 104)
        assertEquals("SPEAKER_ACCEPTED", s.speakerAccepted(7, 9, ticket, 101, 102, 5).single().kind)
        rejects(accepted = 104)
        assertEquals("SPEAKER_REJECT", s.speakerData(7, 9, ticket, 104, speakerPcm(8), 5).single().kind)
        assertTrue(s.speakerData(7, 9, ticket, 102, speakerPcm(8) + speakerPcm(0), 5).isEmpty())
        assertEquals(listOf(AudioRoute.MEDIA, AudioRoute.NAVIGATION), routes)
        assertEquals("SPEAKER_CLOSE", s.speakerEof(7, 9, ticket, 102, 5).single().kind)
        assertEquals("SPEAKER_REJECT", s.speakerData(7, 9, ticket, 102, speakerPcm(0), 5).single().kind)
        assertContentEquals(byteArrayOf(0, 1, 0, 2), consumed.last())
        assertEquals(2, routes.size)
        assertTrue(s.hasPrivateKey)
        s.close()
    }

    @Test fun speakerRejectTimeoutReplacementAndStopSuppressLateSetupAndData() {
        for (mode in 0..3) {
            var delivered = 0
            val s = deviceReady(speaker = speakerConfig({ true }) { delivered++ })
            val ticket = startSpeaker(s)
            val end = when (mode) {
                0 -> cipherFeed(s, speakerReply(2, "403 Forbidden"))
                1 -> s.tick(7, 9, 3005)
                2 -> cipherFeed(s, speakerTrigger(315))
                else -> { s.close(); emptyList() }
            }
            if (mode < 3) assertEquals("SPEAKER_CLOSE", end.first().kind)
            val now = if (mode == 1) 3005L else 5L
            if (mode != 3) {
                assertTrue(s.endpointData(7, 9, 2, cipherFrame(speakerReply(2)), now).isEmpty())
                assertTrue(s.takeSpeakerSetup(7, 9, ticket, now).isEmpty())
            }
            assertEquals("SPEAKER_REJECT", s.speakerAccepted(7, 9, ticket, 101, 102, now).single().kind)
            assertEquals("SPEAKER_REJECT", s.speakerData(7, 9, ticket, 102, speakerPcm(8), now).single().kind)
            assertEquals(0, delivered)
            assertEquals(mode != 3, s.hasPrivateKey)
            s.close()
        }
    }

    @Test fun speakerSetupPartialWritePermissionIsTicketBoundAndExpiresWithoutReplay() {
        val s = deviceReady(speaker = speakerConfig({ binding ->
            binding.generation == 7L && binding.controlConnection == 9L && binding.ticket == 1 &&
                binding.dataSessionId == "314" && binding.accepted == null &&
                ((binding.port == null && binding.listener == null) ||
                    (binding.port == 3456 && binding.listener == 101L))
        }))
        val ticket = startSpeaker(s, complete = false)
        assertEquals("SPEAKER_WRITE_ALLOWED", s.speakerSetupWrite(7, 9, ticket, complete = false, now = 5).single().kind)
        // A partial completion is only another permission check; it does not
        // advance to ANSWER or permit retrying a completed frame.
        assertEquals("SPEAKER_WRITE_ALLOWED", s.speakerSetupWrite(7, 9, ticket, complete = false, now = 6).single().kind)
        assertEquals("SPEAKER_REJECT", s.speakerSetupWrite(8, 9, ticket, complete = false, now = 7).single().kind)
        val expired = s.speakerSetupWrite(7, 9, ticket, complete = false, now = 3_005)
        assertEquals(listOf("SPEAKER_CLOSE", "SPEAKER_REJECT"), expired.map { it.kind })
        assertTrue(s.speakerSetupWrite(7, 9, ticket, complete = true, now = 3_006).single().kind == "SPEAKER_REJECT")
        s.close()
    }

    @Test fun speakerRevocationBetweenReadyAndWriteOrAfterAcceptIsAudioLocal() {
        for (phase in 0..2) {
            var permitted = true
            val s = deviceReady(speaker = speakerConfig({ permitted }) { error("revoked frame") })
            val ticket = if (phase > 0) startSpeaker(s, complete = phase == 2) else cipherFeed(s, speakerTrigger()).last().byteCount.also {
                s.speakerListenerReady(7, 9, it, 3456, 101, 5)
            }
            if (phase == 2) {
                cipherFeed(s, speakerReply(2))
                s.speakerAccepted(7, 9, ticket, 101, 102, 5)
            }
            permitted = false
            val end = when (phase) {
                0 -> s.takeSpeakerSetup(7, 9, ticket, 5)
                1 -> s.speakerSetupWrite(7, 9, ticket, complete = false, now = 5)
                else -> s.speakerData(7, 9, ticket, 102, speakerPcm(8), 5)
            }
            assertEquals("SPEAKER_CLOSE", end.single().kind)
            assertNull(end.single().frame)
            assertTrue(s.hasPrivateKey)
            assertTrue(s.takeSpeakerSetup(7, 9, ticket, 5).isEmpty())
            s.close()
        }
    }

    @Test fun speakerTeardownAndRevocationPreservePlayingVideo() {
        var video = 0
        var audio = 0
        val s = playing(HiSightVideoConsumer { video++; true }, speakerConfig({ true }) { audio++ })
        val wire = cipherFrame(speakerTrigger()) + cipherFrame(speakerTrigger(method = "TEARDOWN"))
        val ended = s.endpointData(7, 9, 2, wire, 6)
        assertEquals(listOf("DMSDP_WRITE", "DMSDP_WRITE", "SPEAKER_CLOSE"), ended.map { it.kind })
        val ticket = startSpeaker(s, now = 6)
        assertEquals(2, ticket)
        assertTrue(s.endpointData(7, 9, 2, cipherFrame(speakerReply(2)), 6).isEmpty())
        assertEquals("SPEAKER_ACCEPTED", s.speakerAccepted(7, 9, ticket, 101, 102, 6).single().kind)
        assertEquals("SPEAKER_CLOSE", s.revokeSpeaker(7, 9, ticket, 6).single().kind)
        assertTrue(s.revokeSpeaker(7, 9, ticket, 6).isEmpty())
        assertEquals("SPEAKER_REJECT", s.speakerData(7, 9, ticket, 102, speakerPcm(0), 6).single().kind)
        assertTrue(s.endpointData(7, 9, 4, ownerVideoPacket(), 7).isEmpty())
        assertEquals(1, video)
        assertEquals(0, audio)
        s.close()
    }

}
