package main

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A login gives the client the cookies of WordPress: name of the user, end of the session, a random token and a
// signature. The key of the signature is random for each start of the program. The program keeps no list of sessions.

const (
	sessionTime    = 48 * time.Hour      // as in WordPress
	rememberedTime = 14 * 24 * time.Hour // with "Remember Me"
	rememberedMore = 12 * time.Hour      // the browser keeps the cookie longer than the session
)

var (
	siteCookie  = regexp.MustCompile(`^(wordpress_logged_in|wordpress_sec|wordpress|wordpressuser|wordpresspass|wp-postpass)_[0-9a-f]{32}=`)
	authCookie  = regexp.MustCompile(`^(wordpress_logged_in|wordpress)_[0-9a-f]{32}=[^;]*%7C[^;]*; (path=[^;]*)`)
	expiry      = regexp.MustCompile(`expires=([^;]+); Max-Age=(\d+)`)
	timeSetting = regexp.MustCompile(`^(wp-settings-time-\d+=)\d+`)
	nonce       = regexp.MustCompile(`\b[0-9a-f]{10}\b`)
	notSafe     = regexp.MustCompile(`[^A-Za-z0-9~+_.?#=&;,/:%!*\[\]()@-]`)
)

// signature returns the HMAC of the parts in hexadecimal digits.
func (s *Site) signature(parts ...string) string {
	h := hmac.New(sha256.New, s.key)
	h.Write([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(h.Sum(nil))
}

// known returns the name of an account as the persona writes it, empty if there is none.
func (s *Site) known(name string) string {
	for _, user := range s.Users {
		if strings.EqualFold(user, strings.TrimSpace(name)) {
			return user
		}
	}
	return ""
}

// login checks the credentials in the event and returns the user of an accepted login.
func (s *Site) login(e *Event) string {
	if user := s.known(e.Username); user != "" {
		for _, password := range s.Passwords[user] {
			if password == strings.TrimSpace(e.Password) {
				e.Login = "accepted"
				return user
			}
		}
	}
	e.Login = "refused"
	return ""
}

// session returns the user and the token of a request with a valid cookie.
func (s *Site) session(r *Request) (user, token string) {
	if len(s.Passwords) == 0 {
		return "", ""
	}
	for _, h := range r.Headers {
		if !strings.EqualFold(h[0], "Cookie") {
			continue
		}
		for _, cookie := range strings.Split(h[1], ";") {
			name, value, _ := strings.Cut(strings.TrimSpace(cookie), "=")
			value, err := url.QueryUnescape(value)
			part := strings.Split(value, "|")
			if err != nil || len(part) != 4 || !strings.HasPrefix(name, "wordpress_") {
				continue
			}
			end, err := strconv.ParseInt(part[1], 10, 64)
			if err != nil || end < time.Now().Unix() || len(s.Passwords[part[0]]) == 0 {
				continue
			}
			if hmac.Equal([]byte(part[3]), []byte(s.signature(cookieKind(name), part[0], part[1], part[2]))) {
				return part[0], part[2]
			}
		}
	}
	return "", ""
}

// randomText returns n random letters and digits.
func randomText(n int) string {
	const characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	text := make([]byte, n)
	rand.Read(text)
	for i, b := range text {
		text[i] = characters[int(b)%len(characters)]
	}
	return string(text)
}

func cookieKind(name string) string {
	if strings.HasPrefix(name, "wordpress_logged_in") {
		return "logged_in"
	}
	return "auth"
}

// origin returns the address of the site under the name that the client uses.
func (s *Site) origin(r *Request) string {
	host, scheme := s.Host, "http://"
	if validHost.MatchString(r.Host) && r.Method != "CONNECT" {
		host = r.Host
	}
	if r.Secure {
		scheme = "https://"
	}
	return scheme + host
}

// begin returns the recorded answer to a login with the cookies of a new session.
func (s *Site) begin(name string, r *Request, user string, remember bool, target string) Answer {
	a := s.answers[name].edit()
	life, more := sessionTime, ""
	if remember {
		life = rememberedTime
		age := life + rememberedMore
		more = "expires=" + time.Now().Add(age).UTC().Format(httpTime) + "; Max-Age=" + strconv.Itoa(int(age.Seconds())) + "; "
	}
	end := strconv.FormatInt(time.Now().Add(life).Unix(), 10)
	token := randomText(43)
	for i, h := range a.Headers {
		m := authCookie.FindStringSubmatch(h[1])
		if m == nil || !strings.EqualFold(h[0], "Set-Cookie") {
			continue
		}
		value := url.QueryEscape(strings.Join([]string{user, end, token, s.signature(cookieKind(m[1]+"_"), user, end, token)}, "|"))
		cookie, secure := m[1], ""
		if r.Secure {
			secure = "; secure"
			if cookie == "wordpress" {
				cookie = "wordpress_sec"
			}
		}
		a.Headers[i][1] = cookie + "_" + strings.Repeat("0", 32) + "=" + value + "; " + more + m[2] + secure + "; HttpOnly"
	}
	return a.header("Location", s.redirect(target, r, "/wp-admin/"))
}

// refresh sets the names and the dates in the cookies of an answer.
func (s *Site) refresh(a Answer, r *Request, at time.Time) {
	for i, h := range a.Headers {
		if !strings.EqualFold(h[0], "Set-Cookie") {
			continue
		}
		sum := md5.Sum([]byte(s.origin(r)))
		value := siteCookie.ReplaceAllString(h[1], "${1}_"+hex.EncodeToString(sum[:])+"=")
		value = timeSetting.ReplaceAllString(value, "${1}"+strconv.FormatInt(at.Unix(), 10))
		if m := expiry.FindStringSubmatch(value); m != nil && !strings.Contains(m[1], " 1970 ") {
			age, _ := strconv.Atoi(m[2])
			end := at.Add(time.Duration(age) * time.Second)
			if age == 0 { // a cookie to delete
				end = at.AddDate(-1, 0, 0)
			}
			value = strings.Replace(value, m[1], end.UTC().Format(httpTime), 1)
		}
		a.Headers[i][1] = value
	}
}

// redirect returns the target of a redirection on the host of the request. Any other target becomes the fallback, a path.
func (s *Site) redirect(target string, r *Request, fallback string) string {
	target = notSafe.ReplaceAllString(target, "")
	u, err := url.Parse(target)
	origin, _ := url.Parse(s.origin(r))
	switch {
	case err != nil || target == "" || u.User != nil || u.Opaque != "":
	case u.Scheme == "" && u.Host == "" && strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//"):
		return target
	case (u.Scheme == "http" || u.Scheme == "https") && strings.EqualFold(u.Host, origin.Host):
		return target
	}
	return origin.String() + fallback
}

// nonceOf returns the nonce of a session in place of a recorded one. The administration accepts every nonce.
func (s *Site) nonceOf(token, recorded string) string {
	return s.signature("nonce", token, strconv.FormatInt(time.Now().Unix()/int64((12*time.Hour).Seconds()), 10), recorded)[:10]
}

// nonces returns the recorded nonces in a text. They have digits and letters, unlike times and numbers.
func nonces(text string) (found []string) {
	for _, n := range nonce.FindAllString(text, -1) {
		if strings.ContainsAny(n, "abcdef") && strings.ContainsAny(n, "0123456789") {
			found = append(found, n)
		}
	}
	return found
}
