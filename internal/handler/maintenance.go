package handler

import (
	"cyberstrike-ai/internal/maintenance"
	"github.com/gin-gonic/gin"
	"strings"
)

func MaintenanceGate() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method == "GET" || c.Request.Method == "HEAD" || strings.HasPrefix(c.Request.URL.Path, "/api/config/backup") {
			c.Next()
			return
		}
		ctx, release, e := maintenance.Lease(c.Request.Context())
		if e != nil {
			c.AbortWithStatusJSON(503, gin.H{"error": e.Error()})
			return
		}
		defer release()
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
}
