package com.pourdata.app.localcdn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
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
        engine = LocalCdnEngine(assetProvider = { path -> assets[path] })
    }

    @Test
    fun `serves jQuery from code jquery com`() {
        val response = engine.serve("code.jquery.com", "/jquery-3.7.1.min.js")
        assertNotNull(response)
        assertEquals(200, response!!.statusCode)
        assertEquals("application/javascript;charset=UTF-8", response.contentType)
        assertEquals("*", response.headers["Access-Control-Allow-Origin"])
        assertEquals("jQuery", response.headers["X-PourData-LocalCDN"])
        assertArrayEquals(assets["localcdn/jquery-3.7.1.min.js"], response.body)
    }

    @Test
    fun `serves Bootstrap CSS and JS from cdn jsdelivr net`() {
        val cssResponse = engine.serve("cdn.jsdelivr.net", "/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css")
        assertNotNull(cssResponse)
        assertEquals(200, cssResponse!!.statusCode)
        assertEquals("text/css;charset=UTF-8", cssResponse.contentType)
        assertEquals("*", cssResponse.headers["Access-Control-Allow-Origin"])
        assertEquals("Bootstrap CSS", cssResponse.headers["X-PourData-LocalCDN"])

        val jsResponse = engine.serve("cdn.jsdelivr.net", "/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js")
        assertNotNull(jsResponse)
        assertEquals(200, jsResponse!!.statusCode)
        assertEquals("application/javascript;charset=UTF-8", jsResponse.contentType)
        assertEquals("Bootstrap JS", jsResponse.headers["X-PourData-LocalCDN"])
    }

    @Test
    fun `serves Lodash from cdnjs cloudflare com`() {
        val response = engine.serve("cdnjs.cloudflare.com", "/ajax/libs/lodash.js/4.17.21/lodash.min.js")
        assertNotNull(response)
        assertEquals(200, response!!.statusCode)
        assertEquals("application/javascript;charset=UTF-8", response.contentType)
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
        assertEquals("text/css;charset=UTF-8", faResponse.contentType)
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

    private fun fileAssetProvider(): AssetProvider {
        val candidates = listOf(
            File("app/src/main/assets"),
            File("src/main/assets")
        )
        val assetsRoot = candidates.firstOrNull { File(it, "localcdn/mappings.json").exists() }
            ?: error("Could not locate app/src/main/assets/localcdn/mappings.json")
        return AssetProvider { assetPath ->
            val file = File(assetsRoot, assetPath)
            if (file.isFile) file.readBytes() else null
        }
    }

    @Test
    fun `mappings json loads multiple hosts and serves jsm with javascript content type`() {
        val realEngine = LocalCdnEngine(fileAssetProvider())
        assertTrue(realEngine.supportedHostCount() >= 20)
        assertTrue(realEngine.mappingCount() >= 100)

        val jqGoogle = realEngine.serve("ajax.googleapis.com", "/ajax/libs/jquery/3.7.1/jquery.min.js")
        assertNotNull(jqGoogle)
        assertEquals(200, jqGoogle!!.statusCode)
        assertEquals("application/javascript;charset=UTF-8", jqGoogle.contentType)
        assertEquals("*", jqGoogle.headers["Access-Control-Allow-Origin"])
        assertEquals("jquery", jqGoogle.libraryName)

        val jqCode = realEngine.serve("code.jquery.com", "/jquery-3.7.1.min.js?ver=123")
        assertNotNull(jqCode)
        assertEquals(200, jqCode!!.statusCode)
        assertEquals("application/javascript;charset=UTF-8", jqCode.contentType)

        val lodashCdnjs = realEngine.serve("cdnjs.cloudflare.com", "/ajax/libs/lodash.js/4.17.21/lodash.min.js")
        assertNotNull(lodashCdnjs)
        assertEquals(200, lodashCdnjs!!.statusCode)
        assertEquals("application/javascript;charset=UTF-8", lodashCdnjs.contentType)

        val bsJsdelivr = realEngine.serve("cdn.jsdelivr.net", "/npm/bootstrap@5.3.8/dist/css/bootstrap.min.css")
        assertNotNull(bsJsdelivr)
        assertEquals(200, bsJsdelivr!!.statusCode)
        assertEquals("text/css;charset=UTF-8", bsJsdelivr.contentType)
    }

    @Test
    fun `sri safe default returns null for unbundled version when fallback is disabled`() {
        val strictEngine = LocalCdnEngine(fileAssetProvider(), allowVersionFallback = { false })
        val match = strictEngine.match("ajax.googleapis.com", "/ajax/libs/jquery/3.99.99/jquery.min.js")
        assertNull(match)
    }

    @Test
    fun `version fallback serves closest bundled version when enabled`() {
        val fallbackEngine = LocalCdnEngine(fileAssetProvider(), allowVersionFallback = { true })
        val response = fallbackEngine.serve("ajax.googleapis.com", "/ajax/libs/jquery/3.99.99/jquery.min.js")
        assertNotNull(response)
        assertEquals(200, response!!.statusCode)
        assertEquals("application/javascript;charset=UTF-8", response.contentType)
        assertEquals("jquery", response.libraryName)
    }

    @Test
    fun `worstCaseTestWebsiteAll17FrameworksPass`() {
        val fallbackEngine = LocalCdnEngine(fileAssetProvider(), allowVersionFallback = { true })
        val frameworks = listOf(
            "use.fontawesome.com" to "/releases/v5.7.2/css/all.css",
            "cdnjs.cloudflare.com" to "/ajax/libs/bootstrap-slider/10.0.0/css/bootstrap-slider.css",
            "cdnjs.cloudflare.com" to "/ajax/libs/animate.css/3.5.2/animate.min.css",
            "cdnjs.cloudflare.com" to "/ajax/libs/toastr.js/2.1.3/toastr.min.css",
            "cdnjs.cloudflare.com" to "/ajax/libs/plyr/3.5.6/plyr.css",
            "ajax.googleapis.com" to "/ajax/libs/jquery/2.1.4/jquery.min.js",
            "cdnjs.cloudflare.com" to "/ajax/libs/wow/1.1.2/wow.min.js",
            "cdnjs.cloudflare.com" to "/ajax/libs/twitter-bootstrap/3.3.7/js/bootstrap.min.js",
            "cdnjs.cloudflare.com" to "/ajax/libs/bootstrap-slider/10.0.0/bootstrap-slider.min.js",
            "cdnjs.cloudflare.com" to "/ajax/libs/jquery-validate/1.17.0/jquery.validate.min.js",
            "cdnjs.cloudflare.com" to "/ajax/libs/jeditable.js/1.7.3/jeditable.min.js",
            "cdnjs.cloudflare.com" to "/ajax/libs/toastr.js/2.1.3/toastr.min.js",
            "cdnjs.cloudflare.com" to "/ajax/libs/lazysizes/4.0.1/lazysizes.min.js",
            "cdnjs.cloudflare.com" to "/ajax/libs/clipboard.js/2.0.1/clipboard.min.js",
            "cdn.jsdelivr.net" to "/npm/p2p-media-loader-core@latest/build/p2p-media-loader-core.min.js",
            "cdnjs.cloudflare.com" to "/ajax/libs/d3/3.5.17/d3.min.js",
            "cdnjs.cloudflare.com" to "/ajax/libs/rickshaw/1.6.3/rickshaw.min.js"
        )

        for ((host, path) in frameworks) {
            val response = fallbackEngine.serve(host, path)
            assertNotNull("Expected LocalCDN match for https://$host$path", response)
            assertEquals(200, response!!.statusCode)
            assertEquals("no-cache", response.headers["Cache-Control"])
            assertEquals("1", response.headers["X-LocalCDN"])
            assertTrue(
                "Expected ;charset=UTF-8 in Content-Type for https://$host$path, got ${response.contentType}",
                response.contentType.endsWith(";charset=UTF-8")
            )
            assertTrue(response.body.isNotEmpty())
        }
    }
    @Test
    fun `use_fontawesome_com and cdnjs webfonts match bundled font-awesome woff2 assets`() {
        val fallbackEngine = LocalCdnEngine(fileAssetProvider(), allowVersionFallback = { true })
        for ((host, path) in listOf(
            "use.fontawesome.com" to "/releases/v5.7.2/webfonts/fa-solid-900.woff2",
            "cdnjs.cloudflare.com" to "/ajax/libs/font-awesome/7.0.1/webfonts/fa-solid-900.woff2"
        )) {
            val response = fallbackEngine.serve(host, path)
            assertNotNull("Expected webfont match for https://$host$path", response)
            assertEquals(200, response!!.statusCode)
            assertEquals("font/woff2", response.contentType)
            assertTrue(response.body.isNotEmpty())
        }
    }

    @Test
    fun `material icons CSS and webfonts and tinymce directory prefix assets match 1 to 1`() {
        val fallbackEngine = LocalCdnEngine(fileAssetProvider(), allowVersionFallback = { true })

        val miCss = fallbackEngine.serve("fonts.googleapis.com", "/css?family=Material+Icons")
        assertNotNull(miCss)
        assertEquals(200, miCss!!.statusCode)
        assertEquals("text/css;charset=UTF-8", miCss.contentType)
        assertEquals("no-cache", miCss.headers["Cache-Control"])

        val miWoff2 = fallbackEngine.serve("fonts.googleapis.com", "/materialicons/v145/MaterialIcons.woff2")
        assertNotNull(miWoff2)
        assertEquals(200, miWoff2!!.statusCode)
        assertEquals("font/woff2", miWoff2.contentType)

        for (path in listOf(
            "/ajax/libs/tinymce/7.2.1/tinymce.min.js",
            "/ajax/libs/tinymce/7.2.1/models/dom/model.min.js",
            "/ajax/libs/tinymce/7.2.1/themes/silver/theme.min.js",
            "/ajax/libs/tinymce/7.2.1/icons/default/icons.min.js"
        )) {
            val tiny = fallbackEngine.serve("cdnjs.cloudflare.com", path)
            assertNotNull("Expected TinyMCE match for $path", tiny)
            assertEquals(200, tiny!!.statusCode)
            assertEquals("application/javascript;charset=UTF-8", tiny.contentType)
            assertEquals("no-cache", tiny.headers["Cache-Control"])
        }
    }
}
