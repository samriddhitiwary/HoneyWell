import streamlit as st
import plotly.express as px
import pandas as pd
from typing import Dict, Any
from cyversec.dashboard.api_client import APIClient

def render_overview(client: APIClient):
    st.markdown("<h1 style='color: #82a1ff;'>SOC Operational Console</h1>", unsafe_allow_html=True)
    st.markdown("Real-time behavioral anomalies and threat vector analysis.")
    st.divider()
    
    # 1. Fetch overview metrics
    metrics = client.get_overview_metrics()
    if not metrics:
        st.info("No logs seeded yet. Please click 'Seed Database' in the sidebar to populate demonstration data.")
        return
        
    # 2. KPI Summary Cards
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-value">{metrics.get("total_events", 0):,}</div>
                <div class="metric-label">Events Analyzed</div>
            </div>
            """,
            unsafe_allow_html=True
        )
    with col2:
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-value" style="color: #FF9800;">{metrics.get("total_alerts", 0):,}</div>
                <div class="metric-label">Alerts Surfaced</div>
            </div>
            """,
            unsafe_allow_html=True
        )
    with col3:
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-value" style="color: #E91E63;">{metrics.get("critical_alerts", 0):,}</div>
                <div class="metric-label">Critical Alerts</div>
            </div>
            """,
            unsafe_allow_html=True
        )
    with col4:
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-value" style="color: #c792ea;">{metrics.get("drift_events_count", 0):,}</div>
                <div class="metric-label">Profile Drift Updates</div>
            </div>
            """,
            unsafe_allow_html=True
        )
        
    st.divider()
    
    # 3. Charts Section
    col_left, col_right = st.columns(2)
    
    with col_left:
        st.subheader("Alerts by Threat Vector Category")
        cat_dist = metrics.get("attack_category_distribution", {})
        if cat_dist:
            df_cat = pd.DataFrame(list(cat_dist.items()), columns=["Category", "Count"])
            fig = px.bar(
                df_cat, x="Count", y="Category", orientation="h",
                color="Count", color_continuous_scale="Viridis",
                template="plotly_dark"
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.text("No alerts logged.")
            
    with col_right:
        st.subheader("Alert Severity Distribution")
        level_dist = metrics.get("risk_level_distribution", {})
        if level_dist:
            df_level = pd.DataFrame(list(level_dist.items()), columns=["Severity", "Count"])
            fig = px.pie(
                df_level, names="Severity", values="Count",
                color="Severity", color_discrete_map={
                    "Low": "#4CAF50", "Medium": "#FF9800",
                    "High": "#F44336", "Very High": "#9C27B0", "Critical": "#E91E63"
                },
                template="plotly_dark", hole=0.4
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.text("No severity counts.")
            
    st.divider()
    
    # 4. Highest Risk Entities & Latency Summary
    col_bot_l, col_bot_r = st.columns(2)
    with col_bot_l:
        st.subheader("Top Risky Entities")
        risky_list = metrics.get("risky_entities", [])
        if risky_list:
            df_risky = pd.DataFrame(risky_list)
            df_risky.columns = ["Entity ID", "Max Risk Score"]
            st.dataframe(df_risky, use_container_width=True, hide_index=True)
        else:
            st.text("No entities logged.")
            
    with col_bot_r:
        st.subheader("Real-Time Inference Latency Profile")
        lat = metrics.get("latency_ms", {})
        st.markdown(
            f"""
            - **Median Latency**: {lat.get("median", 0.0)} ms
            - **95th Percentile Latency**: {lat.get("p95", 0.0)} ms
            - **Inference Status**: Nominal
            """
        )
