import streamlit as st
import plotly.express as px
import pandas as pd
from cyversec.dashboard.api_client import APIClient

def render_entity_history(client: APIClient):
    st.markdown("<h1 style='color: #82a1ff;'>Entity History & Profile</h1>", unsafe_allow_html=True)
    st.markdown("Inspect entity-level behavioral profiles, trusted parameters, and timeline histories.")
    st.divider()
    
    # 1. Selection
    entities = client.get_entities()
    if not entities:
        st.info("No entities found. Seed the database first.")
        return
        
    df_ent = pd.DataFrame(entities)
    entity_ids = list(df_ent["entity_id"])
    
    selected_entity = st.selectbox("Select Entity ID to inspect", entity_ids)
    
    # Fetch details
    profile = client.get_entity_profile(selected_entity)
    timeline = client.get_entity_timeline(selected_entity, limit=50)
    
    if not profile or not timeline:
        st.error("Failed to load entity data.")
        return
        
    # Render layout
    col1, col2 = st.columns([1, 2])
    
    with col1:
        st.subheader("Profile Metadata")
        st.markdown(
            f"""
            - **Entity ID**: {profile.get("entity_id")}
            - **Entity Type**: {profile.get("entity_type")}
            - **Role**: {profile.get("role")}
            - **Department**: {profile.get("department")}
            - **Maturity**: `{profile.get("profile_maturity", "new")}`
            - **Confidence**: `{profile.get("profile_confidence", 0.95):.2f}`
            """
        )
        
        st.divider()
        st.subheader("Registered Trusted Devices")
        trusted_devs = profile.get("trusted_devices", [])
        if trusted_devs:
            df_devs = pd.DataFrame(trusted_devs)
            df_devs.columns = ["Device ID", "Fingerprint", "OS / Firmware", "MAC Hash"]
            st.dataframe(df_devs[["Device ID", "Fingerprint", "OS / Firmware"]], use_container_width=True, hide_index=True)
        else:
            st.text("No registered devices.")
            
        st.divider()
        st.subheader("Allowed Location Centroids")
        locs = profile.get("allowed_locations", [])
        if locs:
            df_locs = pd.DataFrame(locs)
            st.dataframe(df_locs[["city", "country", "lat", "lon"]], use_container_width=True, hide_index=True)
        else:
            st.text("No registered locations.")

    with col2:
        st.subheader("Entity Behavioral Timeline")
        df_time = pd.DataFrame(timeline)
        
        # Plotly chart of risk trend over time
        if not df_time.empty:
            df_time["timestamp"] = pd.to_datetime(df_time["timestamp"])
            fig = px.line(
                df_time, x="timestamp", y="risk_score",
                title="Risk Score Trend (Last 50 Events)",
                labels={"risk_score": "Risk Score (0-100)", "timestamp": "Event Time"},
                template="plotly_dark", markers=True
            )
            # Add line color
            fig.update_traces(line_color="#e91e63")
            st.plotly_chart(fig, use_container_width=True)
            
            # Show timeline table
            st.dataframe(
                df_time[["timestamp", "action", "resource_accessed", "source_ip", "risk_score"]],
                use_container_width=True, hide_index=True
            )
        else:
            st.text("No timeline logs.")
            
    st.divider()
    
    # Working hour distribution
    st.subheader("Working Hour Distribution (Normal Profile vs. Timeline)")
    if not df_time.empty:
        df_time["hour"] = df_time["timestamp"].dt.hour
        # Mean & Std from profile
        mean_h = profile.get("login_hour_mean", 12.0)
        std_h = profile.get("login_hour_std", 3.0)
        
        st.write(f"Normal Profile Working Hour Mean: **{mean_h:.1f}** (Std: **{std_h:.1f}** hours).")
        
        fig_hist = px.histogram(
            df_time, x="hour", nbins=24,
            title="Logged Event Hours (Last 50 events)",
            labels={"hour": "Hour of Day (24h)"},
            template="plotly_dark", color_discrete_sequence=["#82a1ff"]
        )
        st.plotly_chart(fig_hist, use_container_width=True)
