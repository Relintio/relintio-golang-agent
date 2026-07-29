package relintio

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func GinMiddleware(agent *Agent) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Same decision path as the net/http adapter, rendered gin's way.
		switch verdict := agent.Inspect(c.Request); verdict.Kind {
		case VerdictBlock:
			c.Header("Content-Type", "text/html")
			c.String(http.StatusForbidden, blockHTML)
			c.Abort()

		case VerdictPassport:
			http.SetCookie(c.Writer, verdict.Cookie)
			c.Redirect(http.StatusFound, verdict.Location)
			c.Abort()

		case VerdictChallenge:
			c.Header("X-Relintio-Action", "challenge")
			c.Header("X-Relintio-Challenge-URL", verdict.Location)
			c.Redirect(http.StatusFound, verdict.Location)
			c.Abort()

		default:
			c.Next()
		}
	}
}
