// The authenticated backend must return client.authorize(action), including its execution claim.
import java.net.HttpURLConnection
import java.net.URL
import java.io.ByteArrayOutputStream
import org.json.JSONObject

// Android/JVM example. Call from an IO dispatcher, never the UI thread.
// org.json is included on Android; a JVM application must add that library.
// endpoint belongs to YOUR backend, and appSessionToken is its user-session token.
fun reviewWithBackend(endpoint: URL, action: String, requestId: String, appSessionToken: String): JSONObject {
    require(endpoint.protocol == "https" && endpoint.userInfo == null)
    val bytes = action.toByteArray(Charsets.UTF_8)
    require(bytes.size <= 65536)
    val connection = endpoint.openConnection() as HttpURLConnection
    try {
        connection.instanceFollowRedirects = false
        connection.requestMethod = "POST"
        connection.connectTimeout = 15000
        connection.readTimeout = 15000
        connection.doOutput = true
        connection.setRequestProperty("Content-Type", "application/json")
        connection.setRequestProperty("Authorization", "Bearer $appSessionToken")
        connection.outputStream.use { it.write(bytes) }
        check(connection.responseCode in 200..299) { "Review unavailable" }
        val output = ByteArrayOutputStream()
        connection.inputStream.use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                check(output.size() + count <= 1048576) { "Response too large" }
                output.write(buffer, 0, count)
            }
        }
        val review = JSONObject(output.toString("UTF-8"))
        val score = review.getDouble("risk_score")
        check(review.getBoolean("ok") && review.getString("request_id") == requestId &&
            review.getString("analysis_status") == "completed" && score.isFinite() && score in 0.0..1.0 &&
            review.getString("environment") in listOf("sandbox", "production")) { "Invalid review response" }
        check(review.getString("verdict") == "allow") { "Protected action paused" }
        return review
    } finally { connection.disconnect() }
}
