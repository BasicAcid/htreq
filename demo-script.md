# Asciinema Demo Script for htreq

This script provides a suggested flow for recording an asciinema demo.

## Recording Instructions

```bash
# Start recording
asciinema rec htreq-demo.cast

# Follow the script below...

# When done, stop recording (Ctrl+D)
# Upload the cast
asciinema upload htreq-demo.cast

# Copy the URL and replace YOUR_CAST_ID in README.md
```

## Demo Script

### 1. Simple GET Request (5 seconds)
```bash
# Show htreq help
htreq --help

# Simple GET request
echo 'GET /get HTTP/1.1
Host: httpbin.org

' | htreq
```

### 2. POST with JSON (5 seconds)
```bash
# Create a POST request
cat > post.http << 'EOF'
POST /post HTTP/1.1
Host: httpbin.org
Content-Type: application/json
Content-Length: 27

{"name": "demo", "test": 1}
EOF

# Send it and show only body with jq
htreq -f post.http --body | jq
```

### 3. Environment Variables (5 seconds)
```bash
# Create env file
cat > .env << 'EOF'
API_KEY=demo-secret-key
EOF

# Create request with variable
cat > env-request.http << 'EOF'
GET /headers HTTP/1.1
Host: httpbin.org
Authorization: Bearer $API_KEY

EOF

# Send with env expansion
htreq --env-file .env -f env-request.http --body | jq .headers.Authorization
```

### 4. HTTP/2 (5 seconds)
```bash
# Show HTTP/2 in action
htreq --http2 -f post.http | head -1
```

### 5. Cleanup
```bash
# Clean up demo files
rm -f post.http env-request.http .env
```

## Tips for Recording

- **Speed**: Keep it concise (20-30 seconds total)
- **Clear terminal** before each command with `clear`
- **Wait 1-2 seconds** between commands for readability
- **Use comments** like `# Simple GET` before commands
- **Focus on visual impact**: colorized output, timing info
- **End with something impressive**: HTTP/2 or WebSocket

## Alternative: Quick One-Liner Demo

For a super short demo (10 seconds):

```bash
# Clear screen
clear

# One impressive command showing features
echo 'GET /json HTTP/1.1
Host: httpbin.org

' | htreq --body | jq .slideshow.title
```
