package io.github.gcbond.openhc.bridge

import io.github.gcbond.openhc.bridge.auth.invoke
import io.github.gcbond.openhc.core.hisight.HiSightConfig
import io.github.gcbond.openhc.core.hisight.hex
import io.github.gcbond.openhc.core.hisight.control.*
import io.github.gcbond.openhc.core.nearby.Fe35SessionEvent
import kotlinx.serialization.json.*
import kotlin.test.*

/** Exact selected fixed-source expectations, never rebuilt with RtspTemplates.
 * Scripted peer/common platform CTR only: no socket or Apple runtime claim. */
class HiSightControlGoldenTest {
    private val golden=HiSightControlGoldenVectors.root
    private fun JsonObject.s(k:String)=getValue(k).jsonPrimitive.content
    private fun JsonObject.n(k:String)=getValue(k).jsonPrimitive.int
    private fun JsonObject.b(k:String)=getValue(k).jsonPrimitive.boolean
    private fun JsonObject.a(k:String)=getValue(k).jsonArray
    private fun config(c:JsonObject)=HiSightConfig(c.n("screenWidth"),c.n("screenHeight"),
        c.n("videoWidth"),c.n("videoHeight"),c.n("fps"),c.n("dpi"),
        c["gop"]?.jsonPrimitive?.intOrNull,c["bitrate"]?.jsonPrimitive?.intOrNull,
        deviceType=c.n("deviceType"))

    @Test fun fixedParserCorpusHasExactResultsAndFourExplicitStricterRejections() {
        assertEquals(42,golden.a("parser").size)
        for(v in golden.a("parser")) {
            val e=v.jsonObject;val bytes=e.getValue("hex").hex();val index=e.n("sourceIndex")
            if(index>=186) {
                val error=assertFails {RtspParser.parse(bytes)}
                assertEquals("控制消息头含控制字符",error.message,"fixed parser $index")
            } else if(!e.b("ok")) assertFails("fixed parser $index"){RtspParser.parse(bytes)}
            else {
                val m=RtspParser.parse(bytes)
                assertEquals(e.s("first"),m.firstLine,"fixed parser $index")
                assertEquals(e.n("cseq"),m.cseq)
                assertEquals(e.getValue("headers").jsonObject.mapValues{it.value.jsonPrimitive.content},m.headers)
                assertContentEquals(e.getValue("body").hex(),m.body)
            }
        }
    }
    @Test fun fixedRequestLinesAndTransportNeverUsePermissiveEitherOutcome() {
        assertEquals(18,golden.a("requestLines").size);assertEquals(22,golden.a("transport").size)
        for(v in golden.a("requestLines")) {
            val e=v.jsonObject
            if(e.getValue("method")==JsonNull)assertFails{RtspParser.requestMethod(e.s("line"))}
            else assertEquals(e.s("method"),RtspParser.requestMethod(e.s("line")))
        }
        for(v in golden.a("transport")) {
            val e=v.jsonObject
            if(!e.b("ok"))assertFails{parseTransport(e.s("value"))}
            else {val p=parseTransport(e.s("value"));assertEquals(e.n("server"),p.serverPort);assertEquals(e.n("remote"),p.remoteControlPort)}
        }
    }
    @Test fun fixedNoInputCapabilityQueriesAndSelectionsAreExact() {
        val configs=golden.getValue("configs").jsonObject
        assertEquals(17,golden.a("get").size)
        for((name,c) in configs) {
            for(v in golden.a("get")) {
                val e=v.jsonObject
                val expected=e.getValue("results").jsonObject.getValue(name)
                val cap=Capabilities(config(c.jsonObject));val query=e.getValue("query").hex()
                if(expected==JsonNull)assertFails("fixed GET $name"){cap.responseBody(query)}
                else assertEquals(expected.jsonPrimitive.content,cap.responseBody(query),"fixed GET $name")
            }
            for(v in golden.a("set")) {
                val e=v.jsonObject;val cap=Capabilities(config(c.jsonObject))
                cap.select(ParameterText.parameters(e.getValue("body").hex(),arrayListOf()))
                val expected=e.getValue("results").jsonObject.getValue(name).jsonObject
                val selected=expected.getValue("selected").jsonObject
                val actual=cap.mediaSetup(22345,22346,arrayListOf())
                assertEquals(selected.n("width"),actual.selection.width)
                assertEquals(selected.n("height"),actual.selection.height)
                assertEquals(selected.n("fps"),actual.selection.fps)
                val setup=expected.getValue("setup").jsonObject
                assertEquals(setup.n("source"),actual.sourceDeviceType)
                assertTrue(actual.inputEvents.isEmpty() && actual.inputVendors.isEmpty())
                assertTrue(expected.b("setupNoRemote"))
                assertTrue(cap.mediaSetup(22345,-1,arrayListOf()).inputEvents.isEmpty())
            }
        }
    }
    @Test fun twelvePinnedConversationsMatchIndependentWirePlaintextAndTerminalOrdering() {
        assertEquals(12,golden.a("control").size)
        val key=golden.getValue("key").hex()
        for(v in golden.a("control")) {
            val c=v.jsonObject;val name=c.s("name")
            val s=NearbyHiSightLifecycle(config(c.getValue("config").jsonObject),HiSightVideoConsumer{true}){"2026-01-02 13:04:05 PM Fri"}
            s.begin(7236,key)
            val expected=arrayListOf<Pair<String,Boolean>>()
            val actual=arrayListOf<Fe35SessionEvent>()
            var remote=-1
            for(step in c.a("steps")) {
                val e=step.jsonObject
                expected+=e.a("outPlain").mapIndexed{i,p->p.jsonPrimitive.content to e.a("outEncrypted")[i].jsonPrimitive.boolean}
                val out=when(e.s("op")) {
                    "start"->s.connected(3)
                    "feed"->{
                        val input=e.getValue("in").hex()
                        if(e.b("error")) {assertFails(name){s.feed(3,input)};emptyList()}
                        else s.feed(3,input)
                    }
                    "media_connected"->{
                        val video=s.connected(4)
                        if(remote!=-1) {
                            assertEquals(listOf("HISIGHT_CONNECT"),video.map{it.kind},name)
                            assertEquals(5,video.single().channel);assertEquals(remote,video.single().byteCount)
                            video+s.connected(5)
                        } else video
                    }
                    "shutdown"->s.failureWrites()
                    else->error("Unknown fixed operation")
                }
                if(out.any{it.kind=="HISIGHT_NEGOTIATED"})remote=c.a("setup").single().jsonObject.n("remotePort")
                actual+=out
            }
            val frames=actual.filter{it.kind=="HISIGHT_WRITE"}
            assertEquals(expected.size,frames.size,name)
            for((i,pair) in expected.withIndex()) {
                val (plain,encrypted)=pair;val wire=assertNotNull(frames[i].frame)
                val decoder=ControlFrameDecoder();decoder.append(wire,0,wire.size)
                val payload=assertNotNull(decoder.next());assertNull(decoder.next());assertFalse(decoder.hasPartial)
                assertEquals(plain.length+(if(encrypted)16 else 0),payload.size,"$name frame $i")
                val opened=if(encrypted)assertNotNull(invoke(14,key=key,a=payload.copyOfRange(0,16),
                    c=payload.copyOfRange(16,payload.size),size=payload.size-16)) else payload
                assertContentEquals(plain.encodeToByteArray(),opened,"$name frame $i")
            }
            val connects=actual.filter{it.kind=="HISIGHT_CONNECT" && it.channel==4}
            assertEquals(c.a("setup").size,connects.size,name)
            if(connects.isNotEmpty())assertEquals(c.a("setup").single().jsonObject.n("serverPort"),connects.single().byteCount)
            assertFalse(s.active,name);assertTrue(s.failureWrites().isEmpty(),name)
            assertFails(name){s.connected(4)}
            s.close()
        }
    }
}
