package frag

import (
	"net/http"
	"strings"
)

// ChromeUserAgent matches a current Chrome desktop User-Agent.
const ChromeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"

// FirefoxUserAgent matches a current Firefox desktop User-Agent.
const FirefoxUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0"

// SafariUserAgent matches a current Safari macOS User-Agent.
const SafariUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.2 Safari/605.1.15"

// IOSUserAgent matches a current iOS Safari User-Agent.
const IOSUserAgent = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.2 Mobile/15E148 Safari/604.1"

// ApplyChromeHeaders replaces Go's default HTTP headers (like Go-http-client/2.0)
// with realistic Chrome 145 browser fetch headers matching the target origin.
func ApplyChromeHeaders(req *http.Request, host string) {
	req.Header.Set("User-Agent", ChromeUserAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7")
	req.Header.Set("Sec-Ch-Ua", `"Not(A:Brand";v="99", "Google Chrome";v="145", "Chromium";v="145"`)
	req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
	req.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	req.Header.Set("Origin", "https://"+host)
	req.Header.Set("Referer", "https://"+host+"/")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
}

// ApplyProfileHeaders applies HTTP headers consistent with the TLS fingerprint
// used by profileName so non-Chrome profiles do not leak Chrome Client Hints.
func ApplyProfileHeaders(req *http.Request, host, profileName string) {
	req.Header.Del("Sec-Ch-Ua")
	req.Header.Del("Sec-Ch-Ua-Mobile")
	req.Header.Del("Sec-Ch-Ua-Platform")

	if strings.HasPrefix(profileName, "h2-tls") {
		req.Header.Del("User-Agent")
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Accept-Language", "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7")
		return
	}

	var ua string
	switch profileName {
	case "h2-firefox":
		ua = FirefoxUserAgent
	case "h2-safari":
		ua = SafariUserAgent
	case "h2-ios":
		ua = IOSUserAgent
	default:
		ApplyChromeHeaders(req, host)
		return
	}

	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7")
	req.Header.Set("Origin", "https://"+host)
	req.Header.Set("Referer", "https://"+host+"/")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
}
