package frag

import "net/http"

// ChromeUserAgent matches utls.HelloChrome_Auto in utls v1.8.2 (Chrome 133).
const ChromeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"

// ApplyChromeHeaders replaces Go's default HTTP headers (like Go-http-client/2.0)
// with realistic Chrome 133 browser fetch headers matching the target origin.
func ApplyChromeHeaders(req *http.Request, host string) {
	req.Header.Set("User-Agent", ChromeUserAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7")
	req.Header.Set("Sec-Ch-Ua", `"Not(A:Brand";v="99", "Google Chrome";v="133", "Chromium";v="133"`)
	req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
	req.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	req.Header.Set("Origin", "https://"+host)
	req.Header.Set("Referer", "https://"+host+"/")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
}
