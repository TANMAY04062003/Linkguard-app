# PhishGuard Android Frontend

## Open
1. Extract the ZIP.
2. Android Studio -> Open -> choose the `PhishGuard_Android` folder.
3. Allow Gradle sync and install any requested SDK components.
4. Run on an Android emulator.

## Start backend first
In the Python backend folder:
```powershell
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

The app is preconfigured for the Android emulator at `http://10.0.2.2:8000/`.

## Physical phone
In `ApiClient.kt`, replace the base URL with your computer's LAN IPv4 address, e.g. `http://192.168.1.10:8000/`. Both devices must share Wi-Fi. Allow Python through Windows Firewall on private networks if prompted.

## Notes
- Calls `POST /api/v1/scan` and `GET /api/v1/history`.
- Google/VirusTotal API keys stay in the Python backend, never in the Android app.
- Cleartext HTTP is enabled only for local development. Use HTTPS for deployment and disable cleartext traffic.
- If connection fails, verify Uvicorn is running and the base URL is correct.
