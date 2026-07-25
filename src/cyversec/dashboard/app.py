import streamlit as st
import os
import pandas as pd
from typing import Dict, Any

from cyversec.dashboard.api_client import APIClient
from cyversec.dashboard.styles import apply_custom_styles

# 1. Page Configuration
st.set_page_config(
    page_title="CyVerSec SOC Console",
    layout="wide",
    initial_sidebar_state="expanded"
)

# 2. Apply Custom Operations Styles
apply_custom_styles()

def main():
    # Instantiate client
    client = APIClient()
    
    # 3. Sidebar Navigation
    st.sidebar.markdown("<h2 style='text-align: center; color: #82a1ff;'>CyVerSec SOC</h2>", unsafe_allow_html=True)
    st.sidebar.markdown("<p style='text-align: center; color: #a6accd; font-size: 0.85rem;'>Adaptive Behavioral Threat Detection</p>", unsafe_allow_html=True)
    st.sidebar.divider()
    
    # Connection Check
    is_connected = client.get_health()
    if is_connected:
        st.sidebar.success("● Connected to API Server")
    else:
        st.sidebar.error("○ Disconnected from API Server")
        st.sidebar.warning("Please ensure the FastAPI backend is running on http://localhost:8000")
        
    st.sidebar.divider()
    
    # Page selector
    page = st.sidebar.selectbox(
        "Navigation",
        [
            "SOC Overview",
            "Alert Queue",
            "Alert Investigation",
            "Entity History",
            "Relationship Graph",
            "Model & Drift Monitoring",
            "Analyst Feedback Logs"
        ]
    )
    
    st.sidebar.divider()
    
    # Demo and seeding controls
    st.sidebar.subheader("Demo Controls")
    if st.sidebar.button("Reset Database"):
        if client.reset_db():
            st.sidebar.success("Database reset complete.")
        else:
            st.sidebar.error("Database reset failed.")
            
    if st.sidebar.button("Seed Database"):
        with st.sidebar.status("Seeding database (scoring initial events)..."):
            if client.seed_db():
                st.sidebar.success("Database seeded.")
            else:
                st.sidebar.error("Database seeding failed.")
                
    st.sidebar.divider()
    
    # Inject Scenarios
    st.sidebar.subheader("Inject Attack Scenarios")
    scenario = st.sidebar.selectbox(
        "Select Attack Campaign",
        [
            "normal",
            "brute_force",
            "impossible_travel",
            "credential_misuse",
            "lateral_movement",
            "device_spoofing",
            "low_and_slow_exfiltration",
            "insider_drift"
        ]
    )
    
    if st.sidebar.button("Inject Scenario"):
        with st.sidebar.status(f"Injecting {scenario}..."):
            res = client.run_scenario(scenario)
            if res.get("status") == "success":
                st.sidebar.success(f"Injected {res['events_processed']} events!")
                st.toast(f"New Alert Triggered for Scenario: {scenario}!", icon="⚠️")
            else:
                st.sidebar.error("Injection failed.")

    # 4. Routing Page Displays
    # Setup session state to share alert_id between queue and investigation
    if "selected_alert_id" not in st.session_state:
        st.session_state.selected_alert_id = None
        
    if page == "SOC Overview":
        from cyversec.dashboard.pages.overview import render_overview
        render_overview(client)
    elif page == "Alert Queue":
        from cyversec.dashboard.pages.alert_queue import render_alert_queue
        render_alert_queue(client)
    elif page == "Alert Investigation":
        from cyversec.dashboard.pages.alert_investigation import render_alert_investigation
        render_alert_investigation(client)
    elif page == "Entity History":
        from cyversec.dashboard.pages.entity_history import render_entity_history
        render_entity_history(client)
    elif page == "Relationship Graph":
        from cyversec.dashboard.pages.relationship_graph import render_relationship_graph
        render_relationship_graph(client)
    elif page == "Model & Drift Monitoring":
        from cyversec.dashboard.pages.model_monitoring import render_model_monitoring
        render_model_monitoring(client)
    elif page == "Analyst Feedback Logs":
        from cyversec.dashboard.pages.analyst_feedback import render_analyst_feedback
        render_analyst_feedback(client)

if __name__ == "__main__":
    main()
