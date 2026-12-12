package com.pourdata.app.localcdn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import java.nio.charset.StandardCharsets

class LocalCdnEngineTest {

    private lateinit var assets: Map<String, ByteArray>
    private lateinit var engine: LocalCdnEngine

    @Before
    fun setUp() {
        assets = mapOf(
            "localcdn/jquery-3.7.1.min.js" to "/* jquery */".toByteArray(StandardCharsets.UTF_8),
            "localcdn/bootstrap-5.3.3.min.css" to "/* bootstrap css */".toByteArray(StandardCharsets.UTF_8),
            "localcdn/bootstrap-5.3.3.bundle.min.js" to "/* bootstrap js */".toByteArray(StandardCharsets.UTF_8),
            "localcdn/lodash-4.17.21.min.js" to "/* lodash */".toByteArray(StandardCharsets.UTF_8),
            "localcdn/vue-3.5.12.global.prod.js" to "/* vue */".toByteArray(StandardCharsets.UTF_8),
            "localcdn/react-18.3.1.production.min.js" to "/* react */".toByteArray(StandardCharsets.UTF_8),
            "localcdn/fontawesome-6.5.2.min.css" to "/* fontawesome */".toByteArray(StandardCharsets.UTF_8)
        )
        engine = LocalCdnEngine { path -> assets[path] }
    }

    @Test
    fun `serves jQuery from code jquery com`() {
        val response = engine.serve("code.jquery.com", "/jquery-3.7.1.min.js")
        assertNotNull(response)
        assertEquals(200, response!!.statusCode)
        assertEquals("application/javascript; charset=utf-8", response.contentType)
        assertEquals("*", response.headers["Access-Control-Allow-Origin"])
        assertEquals("jQuery", response.headers["X-PourData-LocalCDN"])
        assertArrayEquals(assets["localcdn/jquery-3.7.1.min.js"], response.body)
    }

    @Test
    fun `serves Bootstrap CSS and JS from cdn jsdelivr net`() {
        val cssResponse = engine.serve("cdn.jsdelivr.net", "/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css")
        assertNotNull(cssResponse)
        assertEquals(200, cssResponse!!.statusCode)
        assertEquals("text/css; charset=utf-8", cssResponse.contentType)
        assertEquals("*", cssResponse.headers["Access-Control-Allow-Origin"])
        assertEquals("Bootstrap CSS", cssResponse.headers["X-PourData-LocalCDN"])

        val jsResponse = engine.serve("cdn.jsdelivr.net", "/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js")
        assertNotNull(jsResponse)
        assertEquals(200, jsResponse!!.statusCode)
        assertEquals("application/javascript; charset=utf-8", jsResponse.contentType)
        assertEquals("Bootstrap JS", jsResponse.headers["X-PourData-LocalCDN"])
    }

    @Test
    fun `serves Lodash from cdnjs cloudflare com`() {
        val response = engine.serve("cdnjs.cloudflare.com", "/ajax/libs/lodash.js/4.17.21/lodash.min.js")
        assertNotNull(response)
        assertEquals(200, response!!.statusCode)
        assertEquals("application/javascript; charset=utf-8", response.contentType)
        assertEquals("*", response.headers["Access-Control-Allow-Origin"])
        assertEquals("Lodash", response.headers["X-PourData-LocalCDN"])
    }

    @Test
    fun `serves Vue and React from unpkg com`() {
        val vueResponse = engine.serve("unpkg.com", "/vue@3.5.12/dist/vue.global.prod.js")
        assertNotNull(vueResponse)
        assertEquals(200, vueResponse!!.statusCode)
        assertEquals("Vue", vueResponse.headers["X-PourData-LocalCDN"])

        val reactResponse = engine.serve("unpkg.com", "/react@18.3.1/umd/react.production.min.js")
        assertNotNull(reactResponse)
        assertEquals(200, reactResponse!!.statusCode)
        assertEquals("React", reactResponse.headers["X-PourData-LocalCDN"])
    }

    @Test
    fun `serves Font Awesome CSS from cdnjs cloudflare com and jQuery from ajax googleapis com`() {
        val faResponse = engine.serve("cdnjs.cloudflare.com", "/ajax/libs/font-awesome/6.5.2/css/all.min.css")
        assertNotNull(faResponse)
        assertEquals(200, faResponse!!.statusCode)
        assertEquals("text/css; charset=utf-8", faResponse.contentType)
        assertEquals("Font Awesome CSS", faResponse.headers["X-PourData-LocalCDN"])

        val jqGoogle = engine.serve("ajax.googleapis.com", "/ajax/libs/jquery/3.7.1/jquery.min.js?ver=1")
        assertNotNull(jqGoogle)
        assertEquals(200, jqGoogle!!.statusCode)
        assertEquals("jQuery", jqGoogle.headers["X-PourData-LocalCDN"])
    }

    @Test
    fun `returns null for unknown host or unknown path`() {
        assertNull(engine.match("example.com", "/jquery-3.7.1.min.js"))
        assertNull(engine.serve("example.com", "/jquery-3.7.1.min.js"))
        assertNull(engine.match("cdn.jsdelivr.net", "/npm/unknown-lib@1.0.0/index.js"))
        assertNull(engine.serve("cdn.jsdelivr.net", "/npm/unknown-lib@1.0.0/index.js"))
    }
}
