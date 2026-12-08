# Amazon Cookies Export Script
# Converts Brave browser cookies to a structured JSON file

$ERRORACTION = "Continue"
$SESSIONDATAPath = "$env:USERPROFILE\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Cookies.txt"
$OUTPUTFile = "$env:USERPROFILE\Documents\amazon-cookies-export.json"

# Check if Brave has a cookies file
if (-not (Test-Path $SESSIONDATAPath)) {
    Write-Host "No cookies file found at default profile." -ForegroundColor Yellow
    # Also check for Chrome-like profiles
    $profiles = Get-ChildItem "$env:USERPROFILE\AppData\Local\BraveSoftware\Brave-Browser\User Data" -Directory -ErrorAction SilentlyContinue
    if ($profiles.Count -gt 0) {
        foreach ($profile in $profiles) {
            $cookieFile = Join-Path $profile.FullName "Cookies.txt"
            if (Test-Path $cookieFile) {
                Write-Host "Found cookies file in profile: $($profile.Name)" -ForegroundColor Green
                $SESSIONDATAPath = $cookieFile
                break
            }
        }
    }
}

if (-not (Test-Path $SESSIONDATAPath)) {
    # Try alternative location for Linux/Mac users on Windows VMs
    $ALTERNATIVE_PATH = "$env:USERPROFILE\.local\BraveSoftware\Brave-Browser\User Data\Default\Cookies.txt"
    if (Test-Path $ALTERNATIVE_PATH) {
        Write-Host "Found cookies file at alternative location" -ForegroundColor Green
        $SESSIONDATAPath = $ALTERNATIVE_PATH
    } else {
        Write-Host "No cookies file found. Please ensure Brave browser is open and has stored Amazon session cookies." -ForegroundColor Red
        exit 1
    }
}

Write-Host "`nExtracting cookies from $SESSIONDATAPath..."

# Parse the cookies file (format: filename value last_accessed [flags] [is_secure] [http_only] [session]
$cookies = @()
$lines = Get-Content $SESSIONDATAPath -Raw

# Find all lines containing amazon.com or amz* domains
regexPattern = '\bamazon\.com\b|amz'
foreach ($line in $lines) {
    if ($line -match $regexPattern) {
        # Parse cookie line: name value last_accessed [flags] [is_secure] [http_only] [session]
        $cookieData = $line.Trim().Split(' ')
        $name = $cookieData[0]
        $value = $cookieData[1]
        
        # Last accessed date string format: Mon, DD HH:MM:SS +ZZZZ
        $lastAccessedRaw = $cookieData[2] if ($cookieData.Count -gt 2) else "unknown"
        $dateParts = $lastAccessedRaw.Split(' ')
        $daysSinceEpoch = $dateParts[-1].Trim() if ($dateParts.Count -gt 1) else "0"
        
        # Parse flags: 1=noexpire, 2=httponly, 4=session, 8=secure, 16=expired
        $flags = @{}
        foreach ($flagBit in 1..32) {
            if ($cookieData.Count -gt 4) {
                $flagValue = [int]$cookieData[4] if ($cookieData[4].Length -gt 0) else 0
                if ($flagValue -and ($flagValue -band $flagBit)) {
                    switch ($flagBit) {
                        {$_ -eq 1} {$flags['noExpire'] = 'true'}
                        {$_ -eq 2} {$flags['httpOnly'] = 'true'}
                        {$_ -eq 4} {$flags['session'] = 'true'}
                        {$_ -eq 8} {$flags['secure'] = 'true'}
                    }
                }
            }
        }
        
        $cookie = @{
            name = $name
            value = $value
            lastAccessed = $lastAccessedRaw
            flags = $flags
            isSecure = $flags.ContainsKey('secure') -and $flags['secure'] -eq 'true'
            httpOnly = $flags.ContainsKey('httpOnly') -and $flags['httpOnly'] -eq 'true'
            session = $flags.ContainsKey('session') -and $flags['session'] -eq 'true'
        }
        
        # Store cookie data for Amazon
        if ($name -match 'amz|session\.\w+' -or $name -eq 'amazon-session-id') {
            $cookies += $cookie
        }
    }
}

# If regex didn't work well, try simpler parsing with specific domains
if ($cookies.Count -lt 5) {
    Write-Host "Trying alternative parsing method for Amazon cookies..."
    
    # Find cookie lines with amazon.com specifically
    foreach ($line in $lines) {
        if ($line -match 'amazon\.com|amzn\.') {
            $cookieData = $line.Trim().Split(' ')
            $name = $cookieData[0]
            $value = $cookieData[1]
            
            # Default to not secure or httpOnly unless specified
            $cookie = @{
                name = $name
                value = $value
                lastAccessed = "unknown"
                flags = @{}
                isSecure = $false
                httpOnly = $false
                session = $false
            }
            
            # Parse if flags are present (position 4 in the array, index-based)
            if ($cookieData.Count -ge 5) {
                $flagsStr = $cookieData[4] if ($cookieData[4] -match '^\d+$') else ''
                $flagsBits = [int[]]$flagsStr -split ',' if ($flagsStr -match ',') else @($flagsStr)
                
                foreach ($bit in $flagsBits) {
                    switch ([int]$bit) {
                        1 {$cookie.flags['noExpire'] = 'true'}
                        2 {$cookie.flags['httpOnly'] = 'true'}
                        4 {$cookie.flags['session'] = 'true'}
                        8 {$cookie.flags['secure'] = 'true'}
                    }
                }
            }
            
            if ($name -match 'amz|session' -or $name -eq 'amazon-session-id') {
                $cookies += $cookie
            }
        }
    }
}

Write-Host "Found $($cookies.Count) Amazon cookies."

# Add metadata to the JSON output
$outputData = @{
    exportedAt = Get-Date -Format "o"
    sourceProfile = $SESSIONDATAPath
    sourceBrowser = "Brave Browser"
    exportVersion = "1.0"
    cookies = @{}
} | ConvertTo-Json -Depth 5

# Save to JSON file
$outputData | Out-File -FilePath $OUTPUTFile -Encoding UTF8

Write-Host "`nAmazon cookies exported successfully!" -ForegroundColor Green
Write-Host "Export location: $OUTPUTFile" -ForegroundColor Cyan
Write-Host ""
Write-Host "Sample cookie data:" -ForegroundColor Yellow
$sampleCookie = $cookies | Select-Object -First 3
foreach ($c in $sampleCookie) {
    Write-Host "  Name: $($c.name), Value: $($c.value)"
}
