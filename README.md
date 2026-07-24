# Relintio Go WAF Protection Agent SDK

Official Go middleware and SDK for integrating the Relintio WAF protection system.

## Installation

```bash
go get github.com/Relintio/relintio-golang-agent
```

## Dashboard Deployment Workflow

1. Open **Dashboard → Deployment**, select **Go**, and choose Gin or `net/http`.
2. Download the prepared starter and register Relintio middleware before route handlers.
3. Restart the binary, then open one public HTTP route.
4. Enter that exact URL or public IP endpoint in Relintio and select **Verify target**.

The SDK reports runtime kind `go` and its version during rule synchronization. Policy revisions are received automatically.

## Features

- **Rule Cache Sync:** Periodically syncs active rules in a thread-safe background routine.
- **WAF Check Engine:** Instant threat analysis against local cached rules.
- **Middleware Adapters:** Built-in middleware for standard `net/http` and the `gin` framework.
- **Telemetry Loop:** Non-blocking telemetry reporting back to the Relintio console.

## Quickstart

### Standard `net/http` Integration

```go
package main

import (
    "net/http"
    "time"
    "github.com/Relintio/relintio-golang-agent"
)

func main() {
    agent := relintio.NewAgent(relintio.Config{
        LicenseKey:   "YOUR_LICENSE_KEY",
        Domain:       "example.com",
        ApiUrl:       "https://api.relintio.com/v1",
        SyncInterval: 10 * time.Second,
    })
    
    agent.StartSync()
    defer agent.StopSync()

    mux := http.NewServeMux()
    mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
        w.Write([]byte("Protected by Relintio"))
    })

    // Apply the standard middleware
    protectedHandler := relintio.Middleware(agent)(mux)

    http.ListenAndServe(":8080", protectedHandler)
}
```

### Gin Integration

```go
package main

import (
    "github.com/gin-gonic/gin"
    "github.com/Relintio/relintio-golang-agent"
)

func main() {
    agent := relintio.NewAgent(relintio.Config{
        LicenseKey: "YOUR_LICENSE_KEY",
        Domain: "example.com",
    })
    agent.StartSync()
    defer agent.StopSync()

    r := gin.Default()
    r.Use(relintio.GinMiddleware(agent))

    r.GET("/", func(c *gin.Context) {
        c.String(200, "Secure Route")
    })

    r.Run(":8080")
}
```
