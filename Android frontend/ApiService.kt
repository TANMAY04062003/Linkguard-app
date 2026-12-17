package com.example.phishguard
import retrofit2.Call
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.POST
import retrofit2.http.Query

data class ScanRequest(val url: String, val check_virustotal: Boolean = false)
data class ScanResponse(
    val url: String? = null, val verdict: String? = null, val risk_score: Int? = null,
    val explanation: String? = null, val scanned_at: String? = null, val scan_id: Int? = null,
    val indicators: Indicators? = null, val providers: Providers? = null, val disclaimer: String? = null
)
data class Indicators(
    val https: Boolean? = null, val hostname: String? = null, val url_length: Int? = null,
    val uses_ip_address: Boolean? = null, val contains_punycode: Boolean? = null,
    val has_suspicious_terms: Boolean? = null
)
data class Providers(val google_safe_browsing: GoogleResult? = null)
data class GoogleResult(
    val configured: Boolean? = null, val available: Boolean? = null,
    val matched: Boolean? = null, val threats: List<Threat>? = null, val error: String? = null
)
data class Threat(val threat_type: String? = null, val platform: String? = null, val threat_entry_type: String? = null)
data class HistoryItem(val id: Int, val url: String, val verdict: String, val risk_score: Int, val scanned_at: String)
data class HistoryResponse(val items: List<HistoryItem> = emptyList())

interface PhishGuardApi {
    @POST("api/v1/scan") fun scanUrl(@Body request: ScanRequest): Call<ScanResponse>
    @GET("api/v1/history") fun getHistory(@Query("limit") limit: Int = 10): Call<HistoryResponse>
}
