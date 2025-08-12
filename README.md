# Open source threat intelligence for smes


## Overview
This is an open-source threat intelligence platform designed for SMEs.  
It integrates APIs like VirusTotal, Shodan, and AbuseIPDB to analyze IOCs (IP, domains)  
and provides features such as history tracking, dashboard visualizations, bulk lookup, and alerts.

## Features
- User authentication (login/logout)
- IOC lookup using multiple APIs
- History tracking with delete option
- Dashboard with threat breakdown chart & IP geolocation map
- Bulk IOC lookup
- Email alerts for IOC state changes

## How to Run
1. Install dependencies:
    ```bash
    pip install -r requirements.txt
    ```
2. Run the application:
    ```bash
    python app.py
    ```
3. Access in browser at: `http://127.0.0.1:5000`

## License
MIT License

