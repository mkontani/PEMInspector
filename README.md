# ![logo](imgs/logo.png) PEM Inspector

<div align="center">

![Version](https://img.shields.io/badge/version-1.1.1-blue.svg)
![License](https://img.shields.io/badge/license-ISC-green.svg)
![Chrome Web Store](https://img.shields.io/badge/Chrome%20Web%20Store-Available-brightgreen.svg)

A Chrome extension for parsing and inspecting X.509 certificates and CSR (Certificate Signing Request) PEM data.

[Install from Chrome Web Store](https://chromewebstore.google.com/detail/pem-inspector/pnlfkkekgpandojpmgkboejfgjmdgnch)

</div>

---

## 🎨 Screenshots

### Certificate Analysis Interface

![PEM Inspector - Certificate View](imgs/pem-parser-snapshot01.jpg)

### Modern Dark Mode Support

![PEM Inspector - Dark Mode](imgs/pem-parser-snapshot02.png)


## ✨ Features

### 📜 Certificate Analysis

- **X.509 Certificate Parsing** - Extract and display comprehensive certificate information
- **CSR (Certificate Signing Request) Analysis** - Parse and inspect CSR data
- **Private Key Detection** - Identify private key formats

### 🎨 Rich Display

- **Modern Table Layout** - Clean, organized information presentation
- **Expiry Status Indicators** - Visual indicators for certificate validity
  - ✓ **Valid** - More than 90 days remaining
  - ⚡ **Caution** - 30-90 days remaining
  - ⚠ **Expiring Soon** - Less than 30 days
  - ✗ **Expired** - Certificate has expired
- **Color-Coded Badges** - Certificate type identification

### 🔧 Utility Features

- **One-Click Copy** - Copy any field value with a single click
- **Drag & Drop Support** - Drop PEM files directly onto the interface
- **Context Menu Integration** - Right-click to parse selected PEM data
- **Dark Mode Support** - Automatic dark mode based on system preferences

### 📊 Displayed Information

- Subject & Issuer
- Version & Serial Number
- Validity Period (Valid From/Until)
- Public Key Algorithm & Length
- Signature Algorithm & Hash Algorithm
- Key Usage & Extended Key Usage
- Subject Alternative Names (SANs)

---

## 🚀 Installation

### From Chrome Web Store

1. Visit the [Chrome Web Store page](https://chromewebstore.google.com/detail/pem-inspector/pnlfkkekgpandojpmgkboejfgjmdgnch)
2. Click "Add to Chrome"
3. Confirm the installation

### From Source

1. Clone this repository:

   ```bash
   git clone https://github.com/mkontani/PEMInspector.git
   cd PEMInspector
   ```

2. Install dependencies:

   ```bash
   npm install
   ```

3. Build the extension:

   ```bash
   npm run build
   ```

4. Load the extension in Chrome:
   - Open Chrome and navigate to `chrome://extensions/`
   - Enable "Developer mode"
   - Click "Load unpacked"
   - Select the `PEMInspector` directory

---

## 📖 Usage

### Method 1: Upload File

1. Click the extension icon in the Chrome toolbar
2. Click the file upload area or drag & drop a PEM file (.pem, .crt, .cer, .key, .csr)
3. View the parsed certificate information

### Method 2: Context Menu (Right-Click)

1. Select PEM data on any webpage (text between `-----BEGIN CERTIFICATE-----` and `-----END CERTIFICATE-----`)
2. Right-click on the selection
3. Choose "Parse PEM Data" from the context menu
4. A popup window will display the parsed information

### Method 3: Drag & Drop

1. Open the extension popup
2. Drag a PEM file onto the dashed upload area
3. Release to parse and display the certificate details

---

## 🛠️ Technical Details

### Built With

- **Manifest Version:** 3
- **Libraries:**
  - [jsrsasign](https://github.com/kjur/jsrsasign) - JavaScript RSA-Sign library for cryptographic operations

### Supported Formats

- X.509 Certificates (`.pem`, `.crt`, `.cer`)
- Certificate Signing Requests (`.csr`)
- Private Keys (`.key`)

### Permissions

- `contextMenus` - For right-click context menu integration

---

## 🔗 Links

- [Chrome Web Store](https://chromewebstore.google.com/detail/pem-inspector/pnlfkkekgpandojpmgkboejfgjmdgnch)
- [GitHub Repository](https://github.com/mkontani/PEMInspector)
