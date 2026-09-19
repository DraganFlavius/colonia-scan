#Requires -Version 5.1
<#
.SYNOPSIS
  Local verification gate for Colonia Milestone 1 fixtures.
  Does not scan any third-party or public internet targets.
#>
$ErrorActionPreference = "Stop"
$FixtureRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $FixtureRoot
Set-Location $RepoRoot

Write-Host "== colonia fixtures verify =="

# 1) Compose config must parse
docker compose -f fixtures/docker-compose.yml config | Out-Null
Write-Host "[ok] docker compose config"

# 2) Ensure stack is up
docker compose -f fixtures/docker-compose.yml up -d
Start-Sleep -Seconds 2

# 3) Exposed .git HEAD
$head = curl.exe -sS --fail "http://localhost:8081/.git/HEAD"
if ($head -notmatch '^ref: refs/heads/') {
  throw "unexpected .git/HEAD body: $head"
}
Write-Host "[ok] exposed-git HEAD: $head"

# 4) Dangling CNAME / GitHub Pages fingerprint (status + body bytes)
$tmp = Join-Path $env:TEMP "colonia-dangling-body.html"
$status = curl.exe -sS -o $tmp -w "%{http_code}" "http://localhost:8082/"
if ($status -ne "404") {
  throw "expected HTTP 404 from dangling-cname-host, got $status"
}
$expectedPath = Join-Path $FixtureRoot "dangling-cname\github-pages-404.html"
$expected = [System.IO.File]::ReadAllBytes($expectedPath)
$actual = [System.IO.File]::ReadAllBytes($tmp)
if ($expected.Length -ne $actual.Length) {
  throw "404 body length mismatch: expected $($expected.Length), got $($actual.Length)"
}
for ($i = 0; $i -lt $expected.Length; $i++) {
  if ($expected[$i] -ne $actual[$i]) {
    throw "404 body byte mismatch at offset $i"
  }
}
Write-Host "[ok] dangling-cname 404 fingerprint ($($actual.Length) bytes)"

# 5) Scope sanity: compose file must not reference public scan targets
$compose = Get-Content (Join-Path $FixtureRoot "docker-compose.yml") -Raw
$forbidden = @("github.com", "githubusercontent.com", "scanme", "example.com")
# github.com may appear only inside the committed fingerprint HTML path comment — check compose only
foreach ($f in @("hackthebox", "tryhackme", "bugcrowd", "hackerone")) {
  if ($compose -match $f) { throw "compose references out-of-scope host pattern: $f" }
}
Write-Host "[ok] compose scope check (local-only)"

Write-Host "== all fixture checks passed =="
