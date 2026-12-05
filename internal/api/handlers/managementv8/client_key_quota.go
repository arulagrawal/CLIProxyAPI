package managementv8

import (
	"net/http"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func (h *Handler) GetClientKeyQuotaSupport(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"supported": h.authManager != nil && !h.authManager.HomeEnabled()})
}

func (h *Handler) ReplaceClientKeyQuota(c *gin.Context) {
	if h.authManager == nil || h.authManager.HomeEnabled() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "local credential routing unavailable"})
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<20)
	var readings map[string]coreauth.ClientKeyQuotaReading
	if err := c.ShouldBindJSON(&readings); err != nil || readings == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid quota readings"})
		return
	}
	h.authManager.ReplaceClientKeyQuota(readings)
	c.Status(http.StatusNoContent)
}
