package com.example.phishguard
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory

object ApiClient {
    // Emulator: 10.0.2.2 reaches the development computer's localhost.
    // Physical phone: replace with your computer's LAN IPv4 address.
    private const val BASE_URL = "http://10.200.191.130:8000/"
    val api: PhishGuardApi by lazy {
        Retrofit.Builder().baseUrl(BASE_URL)
            .addConverterFactory(GsonConverterFactory.create()).build()
            .create(PhishGuardApi::class.java)
    }
}
