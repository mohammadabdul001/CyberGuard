# CyberGuard – Cybersecurity Monitoring Dashboard

CyberGuard is a web-based cybersecurity monitoring application built with **Python Flask, MySQL, HTML, CSS, and JavaScript**. It provides a centralized dashboard for viewing system security information, network activity, and potential threats.

The application brings together IP reputation checks, Windows security monitoring, and login activity tracking in one interface.

## Features

- **IP reputation checking:** Integrates with the VirusTotal API to check IP reputation and identify potentially suspicious IP addresses.
- **Windows Firewall monitoring:** Displays Windows Firewall status and related monitoring information.
- **Windows Security Event Log monitoring:** Retrieves and presents relevant Windows security events.
- **Login activity tracking:** Tracks login-related activity for security monitoring.
- **User authentication:** Provides authenticated access to the dashboard.
- **Database integration:** Uses MySQL to store and manage application data.
- **Centralized dashboard:** Presents security and monitoring information through a web interface.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web application framework |
| MySQL | Database |
| HTML | Page structure |
| CSS | Styling and layout |
| JavaScript | Client-side interactivity |
| VirusTotal API | IP reputation checks |
| Windows Security Event Log | Windows security event monitoring |
| Windows Firewall | Firewall status monitoring |
| psutil | System and process information |

## Project Structure

The exact structure may differ depending on your implementation. A typical Flask layout is:

```text
CyberGuard/
├── app.py
├── templates/
│   └── ...
├── static/
│   ├── css/
│   ├── js/
│   └── ...
├── requirements.txt
├── .env
└── README.md
```

Update this tree to match the actual files and folders in your repository.

## Prerequisites

- Python 3.x
- MySQL Server
- A Windows environment for the Windows Firewall and Windows Security Event Log monitoring features
- A VirusTotal API key for IP reputation checks
- Required Python packages listed in `requirements.txt`

## Installation and Setup

1. **Clone the repository**

   ```bash
   git clone <YOUR_REPOSITORY_URL>
   cd CyberGuard
   ```

2. **Create and activate a virtual environment**

   ```bash
   python -m venv venv
   ```

   Windows:

   ```bash
   venv\Scripts\activate
   ```

   macOS/Linux (for development of the web application; Windows-specific monitoring features may not work):

   ```bash
   source venv/bin/activate
   ```

3. **Install dependencies**

   ```bash
   pip install -r requirements.txt
   ```

   If your project does not yet have a `requirements.txt`, create one containing the packages your application actually imports.

4. **Configure MySQL**

   Create a MySQL database and configure the database connection using the settings expected by your application. Add the database name, username, password, host, and port to your local configuration or environment variables, as applicable.

5. **Configure the VirusTotal API**

   Obtain an API key from VirusTotal and provide it through the configuration method used by your application. Do not commit API keys or database passwords to source control.

6. **Run the application**

   Use the entry point configured in your project. For example, if your Flask entry point is `app.py`:

   ```bash
   python app.py
   ```

   Open the local URL printed by Flask in your browser (commonly `http://127.0.0.1:5000/`).

> **Configuration note:** The database setup, environment-variable names, application entry point, and local URL above are examples. Match them to the actual configuration and files in your project.

## Usage

1. Start the Flask application.
2. Sign in using an account configured for the application.
3. Open the dashboard to review available security and network monitoring information.
4. Use the IP reputation feature to check an IP address through VirusTotal.
5. Review the Windows Firewall information, Windows Security Event Logs, and login activity presented by the application.

The available screens and actions depend on the features enabled in your implementation.

## Security Notes

- Keep VirusTotal API keys, database credentials, and secret keys out of the repository.
- Use environment variables or a protected local configuration file for secrets.
- Do not expose the Flask development server directly to the public internet.
- Restrict access to security logs and monitoring data to authorized users.
- Validate and sanitize user input before processing or storing it.

## Platform Compatibility

Windows Firewall and Windows Security Event Log monitoring are Windows-specific features. Run the application on a Windows system with the permissions required by the monitoring operations. The Flask dashboard itself may be usable on other platforms, but those Windows-specific integrations may not be available.

## Future Enhancements

Possible improvements include:

- Real-time alerts for suspicious activity
- More detailed network traffic analysis
- Exportable security reports
- Role-based access control
- Additional threat intelligence integrations

These are potential enhancements and should not be considered implemented unless they are present in the project.

## Author

**Project:** CyberGuard – Cybersecurity Monitoring Dashboard

## Disclaimer

CyberGuard is an educational and monitoring project. Its findings should be treated as security indicators and verified before taking action. An IP reputation result or system event alone does not prove that a system has been compromised.
