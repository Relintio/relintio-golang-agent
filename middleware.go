package relintio

import (
	"fmt"
	"net/http"
)

func Middleware(agent *Agent) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The passport check, the token exchange and the challenge round
			// trip all live in Inspect, so this adapter and the gin one cannot
			// drift apart on any of them.
			switch verdict := agent.Inspect(r); verdict.Kind {
			case VerdictBlock:
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, blockHTML)

			case VerdictPassport:
				http.SetCookie(w, verdict.Cookie)
				http.Redirect(w, r, verdict.Location, http.StatusFound)

			case VerdictChallenge:
				// The headers stay for clients that inspect the redirect rather
				// than follow it: a React front end reads them to raise its own
				// overlay instead of navigating the page away.
				w.Header().Set("X-Relintio-Action", "challenge")
				w.Header().Set("X-Relintio-Challenge-URL", verdict.Location)
				http.Redirect(w, r, verdict.Location, http.StatusFound)

			default:
				next.ServeHTTP(w, r)
			}
		})
	}
}
