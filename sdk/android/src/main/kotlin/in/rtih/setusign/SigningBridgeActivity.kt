package `in`.rtih.setusign

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.util.Base64
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.json.JSONObject

/**
 * The Android "bridge" — how any OTHER app or a mobile web view gets a signature
 * without embedding the SDK.
 *
 *  • App-to-app:  startActivityForResult(Intent("in.rtih.setusign.SIGN")
 *                   .putExtra("document", bytes).putExtra("name", "file.pdf"))
 *  • Web view:    window.location = "setusign://sign?doc=<base64>&name=file.pdf"
 *                   (from a page inside a Chrome Custom Tab / WKWebView-equivalent)
 *
 * Both routes carry the exact JSON contract used by the loopback bridge in
 * /prototype, so "irrespective of the development stack" holds across web, native
 * and cross-app calls. The signing UI (PIN entry) is owned here, in the trusted
 * companion app — the caller never sees the PIN.
 */
class SigningBridgeActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val request = parseRequest(intent) ?: return finishWithError("BAD_REQUEST")

        // In production: show PIN sheet, then sign. Sketch: assume PIN collected.
        CoroutineScope(Dispatchers.Main).launch {
            try {
                val setusign = SetuSign.attach(applicationContext)
                val result = setusign.sign(request.document, request.pin)
                finishWithResult(result)
            } catch (e: SetuSignException.BadPin) {
                finishWithError("BAD_PIN", e.triesRemaining)
            } catch (e: SetuSignException) {
                finishWithError("NO_TOKEN")
            }
        }
    }

    private data class Request(val name: String, val document: ByteArray, val pin: String)

    private fun parseRequest(intent: Intent): Request? {
        // Web-view deep link: setusign://sign?doc=<base64>&name=...
        intent.data?.takeIf { it.scheme == "setusign" }?.let { uri: Uri ->
            val doc = uri.getQueryParameter("doc") ?: return null
            return Request(
                name = uri.getQueryParameter("name") ?: "document",
                document = Base64.decode(doc, Base64.URL_SAFE),
                pin = uri.getQueryParameter("pin").orEmpty(),
            )
        }
        // App-to-app intent extras.
        val bytes = intent.getByteArrayExtra("document") ?: return null
        return Request(
            name = intent.getStringExtra("name") ?: "document",
            document = bytes,
            pin = intent.getStringExtra("pin").orEmpty(),
        )
    }

    private fun finishWithResult(result: SignResult) {
        val payload = JSONObject()
            .put("ok", true)
            .put("algorithm", result.algorithm)
            .put("cmsBase64", Base64.encodeToString(result.cms, Base64.NO_WRAP))
            .put("signedAt", result.signedAt.time)
        setResult(RESULT_OK, Intent().putExtra("result", payload.toString()))
        finish()
    }

    private fun finishWithError(code: String, tries: Int? = null) {
        val payload = JSONObject().put("ok", false).put("code", code)
        tries?.let { payload.put("triesRemaining", it) }
        setResult(RESULT_CANCELED, Intent().putExtra("result", payload.toString()))
        finish()
    }
}
