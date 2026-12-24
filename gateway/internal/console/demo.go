package console

// DemoKeys are the API keys of the tenants in
// internal/migrate/seed/001_demo_tenants.sql. They are public test
// credentials, printed in the README, and exist only where SEED_DEMO_TENANTS=1.
// The playground offers them so a demo needs no copy and paste. A key is used
// only if a tenant with that id is actually loaded and the key resolves to it.
var DemoKeys = map[string]string{
	"acme":     "sk-demo-acme-4f1d9a7c2b6e",
	"globex":   "sk-demo-globex-8c3e5b1a9d7f",
	"initech":  "sk-demo-initech-2a6f8d4c1e9b",
	"umbrella": "sk-demo-umbrella-7e9b3c5a1f2d",
	"hooli":    "sk-demo-hooli-5d2c7a9e3b1f",
	"stark":    "sk-demo-stark-9a1f3e7c5b2d",
}
