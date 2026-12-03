$ProgressPreference = 'SilentlyContinue'
Get-Process wasm-direct-controller* | ForEach-Object { (Get-FileHash $_.Path).Hash }
