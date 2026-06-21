# CyberGuardian AI: Enterprise Network Intrusion Detection Platform

CyberGuardian AI is an advanced, real-time AI-powered SIEM and IDS platform built to identify and mitigate network threats. Utilizing a core ML model trained on the NSL-KDD dataset, this system provides deep insights into network traffic patterns.

## Key Features

- **Real-Time AI Analysis**: Integrates the original `model.pkl` from the base repository to predict attacks (DOS, PROBE, R2L, U2R) in real-time.
- **Cyberpunk SOC Dashboard**: A high-performance, animated dashboard with line charts, area charts, and threat distribution pie charts.
- **Deep Packet Inspection (DPI)**: Simulated inspection module detecting SYN floods, port scanning, and suspicious authentication attempts.
- **Interactive Threat Simulator**: Safely simulate enterprise-scale attacks to test your response capabilities.
- **Live Anomaly Scoring**: Real-time confidence scoring for every network event.
- **Enterprise Reporting**: Export high-fidelity alert logs and traffic statistics as CSV for further analysis.
- **Session Tracking**: Monitor source-to-destination session behavior and anomaly concentration.

## Technical Architecture

- **Backend**: Node.js Express server with Socket.io for WebSocket streaming.
- **ML Integration**: Python bridge connecting to a Scikit-Learn model via `joblib`.
- **Database**: SQLite for persistent alert logging and traffic history.
- **Frontend**: React 19 with Vite, Tailwind CSS 4, Framer Motion for animations, and Recharts for data visualization.

---
*Developed as an upgrade to the [Network-Intrusion-Detection-System](https://github.com/vicky60629/Network-Intrusion-Detection-System) repository.*
