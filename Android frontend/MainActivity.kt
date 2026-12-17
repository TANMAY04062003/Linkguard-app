package com.example.phishguard
import android.content.Context
import android.graphics.Color
import android.os.Bundle
import android.view.View
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import retrofit2.Call
import retrofit2.Callback
import retrofit2.Response

class MainActivity : AppCompatActivity() {
    private lateinit var urlInput: EditText
    private lateinit var scanButton: Button
    private lateinit var progress: ProgressBar
    private lateinit var verdictText: TextView
    private lateinit var scoreText: TextView
    private lateinit var explanationText: TextView
    private lateinit var detailsText: TextView
    private lateinit var historyText: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        urlInput = findViewById(R.id.urlInput)
        scanButton = findViewById(R.id.scanButton)
        progress = findViewById(R.id.progress)
        verdictText = findViewById(R.id.verdictText)
        scoreText = findViewById(R.id.scoreText)
        explanationText = findViewById(R.id.explanationText)
        detailsText = findViewById(R.id.detailsText)
        historyText = findViewById(R.id.historyText)
        scanButton.setOnClickListener { scanUrl() }
        findViewById<Button>(R.id.historyButton).setOnClickListener { loadHistory() }
    }

    private fun scanUrl() {
        val url = urlInput.text.toString().trim()
        if (url.isEmpty()) { urlInput.error = "Paste a URL to scan"; return }
        if (!url.startsWith("http://", true) && !url.startsWith("https://", true)) {
            urlInput.error = "URL must start with http:// or https://"; return
        }
        val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
        imm.hideSoftInputFromWindow(urlInput.windowToken, 0)
        setLoading(true)
        verdictText.text = "SCANNING..."
        scoreText.text = ""; explanationText.text = ""; detailsText.text = ""
        ApiClient.api.scanUrl(ScanRequest(url, false)).enqueue(object : Callback<ScanResponse> {
            override fun onResponse(call: Call<ScanResponse>, response: Response<ScanResponse>) {
                setLoading(false)
                if (response.isSuccessful) response.body()?.let { showResult(it) }
                    ?: showError("The server returned an empty response.")
                else showError("Server error ${response.code()}: ${response.errorBody()?.string().orEmpty()}")
            }
            override fun onFailure(call: Call<ScanResponse>, t: Throwable) {
                setLoading(false)
                showError("Cannot connect to the API. Check that Uvicorn is running and the API address is correct.\n${t.localizedMessage}")
            }
        })
    }

    private fun showResult(r: ScanResponse) {
        val verdict = r.verdict?.uppercase() ?: "UNKNOWN"
        verdictText.text = verdict
        verdictText.setTextColor(when (verdict) {
            "MALICIOUS" -> Color.rgb(190, 35, 45)
            "SUSPICIOUS" -> Color.rgb(190, 110, 0)
            "NO_THREAT_DETECTED" -> Color.rgb(30, 130, 75)
            else -> Color.rgb(80, 90, 105)
        })
        scoreText.text = r.risk_score?.let { "Risk score: $it/100" } ?: "Risk score unavailable"
        explanationText.text = r.explanation ?: "No explanation returned."
        val google = r.providers?.google_safe_browsing
        val googleStatus = when {
            google?.matched == true -> "Google Safe Browsing: Threat matched"
            google?.available == true -> "Google Safe Browsing: No match"
            else -> "Google Safe Browsing: Unavailable"
        }
        detailsText.text = buildString {
            appendLine(googleStatus)
            google?.threats?.mapNotNull { it.threat_type }?.takeIf { it.isNotEmpty() }?.let { appendLine("Threat category: ${it.joinToString()}") }
            appendLine("Website: ${r.indicators?.hostname ?: "Unknown"}")
            appendLine("HTTPS: ${if (r.indicators?.https == true) "Yes" else "No"}")
            appendLine("IP address used: ${r.indicators?.uses_ip_address ?: false}")
            appendLine("Scan ID: ${r.scan_id ?: "Unavailable"}")
            appendLine()
            append("A result with no detected threat does not guarantee a URL is safe.")
        }
        loadHistory()
    }

    private fun loadHistory() {
        ApiClient.api.getHistory().enqueue(object : Callback<HistoryResponse> {
            override fun onResponse(call: Call<HistoryResponse>, response: Response<HistoryResponse>) {
                if (!response.isSuccessful) return
                val items = response.body()?.items.orEmpty()
                historyText.text = if (items.isEmpty()) "No scans yet." else items.joinToString("\n\n") {
                    "#${it.id}  ${it.verdict.uppercase()}  (${it.risk_score}/100)\n${it.url}"
                }
            }
            override fun onFailure(call: Call<HistoryResponse>, t: Throwable) {
                historyText.text = "Could not load scan history."
            }
        })
    }

    private fun setLoading(value: Boolean) {
        progress.visibility = if (value) View.VISIBLE else View.GONE
        scanButton.isEnabled = !value
        scanButton.text = if (value) "SCANNING..." else "SCAN URL"
    }
    private fun showError(message: String) {
        verdictText.text = "SCAN FAILED"
        verdictText.setTextColor(Color.rgb(190, 35, 45))
        explanationText.text = message
        Toast.makeText(this, "Unable to complete scan", Toast.LENGTH_SHORT).show()
    }
}
