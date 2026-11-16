# Data Pond

Data Pond is the local controller of Connected Data Lake. One controller process runs on each machine, joins the account of its user, and serves every resource of that machine to the console through HTTP. The console at `console.mobilex.kr` stays a stateless frontend; every backend function runs in the local controller.

## Microsoft Store Listing Data

### 1. Pricing and Availability

- Price: free.
- Markets: every market.
- Visibility: public.
- Release: published as soon as certification completes.

### 2. Properties

- App name: Data Pond.
- Category: Developer tools.
- Subcategory: Networking and storage.
- Support contact: Ho Kim <ho.kim@ulagbulag.io>.
- Website: https://console.mobilex.kr.
- Privacy policy: https://console.mobilex.kr.
- Product declarations: the app runs a background controller with full access to the machine, as the user grants at installation.

### 3. Age Ratings

- Rating: suitable for every age (IARC 3+, PEGI 3, ESRB Everyone).
- Content: zero violence, zero mature content, zero purchases; user-to-user interaction runs only between the machines of one account and the people its owner invites.

### 4. Packages

- Package name: `Data Pond`.
- Publisher display name: Ho Kim.
- Architectures: x64 and arm64.
- Install location: `Program Files/wasm-direct/Data Pond`.
- Data: one JSON settings file of at most 4 KiB and its log files in the data directory that Microsoft defines for the package; Windows Settings counts them in the data usage of Data Pond, and the reset button removes them.
- Update: every update after the first installation arrives through the automatic update of the controller, with zero windows and zero downtime.

### 5. Microsoft Store Listing

- Short description: one controller for every machine of your account.
- Description: Data Pond connects every machine of one account into one cluster. From the console of any machine, the user reaches the network, the VPN, the filesystems and the remote desktop of every other machine, with zero registration steps.
- Features: one process with a tray icon (Open, About, Stop); automatic resource registration; drive-letter mounts over FS-over-WebSocket; hole-punched VPN; remote desktop; automatic update with zero downtime.
- Screenshots: the console dashboard, the filesystem tab, the remote desktop view.

### 6. Submission Options

- Publishing hold: publish at once after certification.
- Notes for certification: the controller requests full access to the machine because the user grants every permission by installing it.

### 7. Further Windows Store Registration Data

- Capabilities: `runFullTrust`, `internetClient`, `internetClientServer`, `privateNetworkClientServer`.
- Identity: `Data Pond` with the publisher of the signing certificate once signing starts.
- Minimum system: Windows 11.

### 8. winget Package

The winget package carries the MSIX file in package form. The MSIX file holds broad permissions, so Store certification grants it with great difficulty and the Store route leaves automatic update out of reach; the winget package keeps both the full permissions and the automatic update.
