package secret

import "testing"

func TestSpeaks(t *testing.T) {
	for name, want := range map[string]bool{
		"key": true, "api_key": true, "application_key": true, "app_key": true, "appkey": true, "applicationKey": true, "APIKey": true, "sig": true, "X-Amz-Signature": true,
		"sessionid": true, "session": true, "JSESSIONID": true, "auth": true, "access_token": true, "nextPageToken": true, "client_secret": true, "filter[token]": true, "projectKey": true, "sid": true,
		"GITHUB_PAT": true, "JIRA_PASS": true, "pat": true, "pass": true, "userPass": true, "passcode": true, "passwords": true, "tokens": true, "API_KEY_2": true, "JIRA_COOKIE": true, "OKTA_BEARER": true, "DB_CREDS": true, "MFA_OTP": true, "sacred": false, "token1": true, "oauth2": true,
		"passed": false, "passenger": false, "path": false, "pattern": false, "patch": false, "bypass": false, "compass": false, "COMPASS_URL": false, "PATH": false, "s": false, "2": false,
		"author": false, "authored_by": false, "page": false, "page[size]": false, "state": false, "design": false, "keyword": false, "since": false, "tokenize": false, "": false, "side": false,
	} {
		if Speaks(name) != want {
			t.Errorf("%q: %v", name, !want)
		}
	}
}
