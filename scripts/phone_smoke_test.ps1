$SERIAL = if ($env:ADB_SERIAL) { $env:ADB_SERIAL } else { YOUR_DEVICE_SERIAL }
$ErrorActionPreference = 'Continue'
function Wait-Up {
    for ($i=0; $i -lt 150; $i++) {
        adb -s $SERIAL shell true 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { return $true }
        Start-Sleep -Seconds 2
    }
    return $false
}
if (-not (Wait-Up)) { "FAIL: device unavailable"; exit 1 }

$id = (adb -s $SERIAL shell "getprop ro.product.device; getprop ro.product.model; getprop ro.boot.vbmeta.device_state" 2>&1) -join " "
"device: $($id -join ' / ')"
if ($id -notmatch 'judyln') { "FAIL: not the expected device"; exit 1 }

$tests = @(
    @{ name='kgsl_pm4';       host='lab\gpu\kgsl_test';           args='';        expect='marker 0x800=cafebabe' },
    @{ name='signalfd_spray'; host='lab\binder\signalfd_spray';   args='';        expect='masks mismatched=0' },
    @{ name='binder_trigger'; host='lab\binder\binder_trigger';   args='4 5 1 0'; expect='send_ok=[1-9]' }
)

$pass = 0; $fail = 0
foreach ($t in $tests) {
    $bin = "kgsl_smoke_$($t.name)"
    adb -s $SERIAL push "C:\Users\kaislate\.t3\projects\lg-g7-thinq\$($t.host)" "/data/local/tmp/$bin" 2>&1 | Out-Null
    adb -s $SERIAL shell "chmod 755 /data/local/tmp/$bin" 2>$null
    $out = (adb -s $SERIAL shell "timeout 40 /data/local/tmp/$bin $($t.args)" 2>&1) -join "`n"
    if ($out -match $t.expect) { "PASS $($t.name)"; $pass++ }
    else { "FAIL $($t.name)"; ($out -split "`n" | Select-Object -Last 8) -join "`n"; $fail++ }
}
"tests: pass=$pass fail=$fail"
exit ($fail -gt 0)
