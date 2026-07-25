import streamlit as st
import plotly.express as px
import pandas as pd
from typing import Dict, Any
from cyversec.dashboard.api_client import APIClient

def render_alert_investigation(client: APIClient):
    st.markdown("<h1 style='color: #82a1ff;'>Alert Investigation</h1>", unsafe_allow_html=True)
    st.markdown("Detailed forensic investigation of flagged behavioral deviations.")
    st.divider()
    
    # 1. Check selected alert
    alert_id = st.session_state.selected_alert_id
    if not alert_id:
        # Check if there is any alert in the queue we can select
        alerts = client.get_alerts()
        if not alerts:
            st.info("No active alerts to investigate. Seed the database first.")
            return
        # Use first alert ID
        alert_id = alerts[0]["alert_id"]
        st.session_state.selected_alert_id = alert_id
        
    st.write(f"Investigating Alert: **{alert_id}**")
    
    # 2. Fetch alert details
    alert = client.get_alert_by_id(alert_id)
    if not alert:
        st.error("Failed to load alert details.")
        return
        
    # Render layout
    col1, col2 = st.columns([1, 2])
    
    with col1:
        st.subheader("Anomaly Risk Summary")
        risk = alert.get("risk_score", 0.0)
        level = alert.get("risk_level", "Low")
        
        # Color formatting
        color_map = {"Low": "#4CAF50", "Medium": "#FF9800", "High": "#F44336", "Very High": "#9C27B0", "Critical": "#E91E63"}
        color = color_map.get(level, "#ffffff")
        
        st.markdown(
            f"""
            <div style="background: rgba(30, 34, 51, 0.6); padding: 25px; border-radius: 12px; border-left: 5px solid {color}; text-align: center;">
                <div style="font-size: 3rem; font-weight: 800; color: {color};">{int(risk)}</div>
                <div style="font-size: 1.1rem; color: #eceef4; font-weight: 600; text-transform: uppercase;">{level} RISK</div>
                <div style="font-size: 0.85rem; color: #a6accd; margin-top: 10px;">
                    Target ID: {alert.get("entity_id")}<br/>
                    Type: {alert.get("entity_type")}<br/>
                    Timestamp: {alert.get("timestamp")}
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )
        
        st.divider()
        st.subheader("Classification Outcome")
        st.write(f"**Predicted Threat Category:** `{alert.get('attack_category')}`")
        st.write(f"**Calibrated Confidence:** `{alert.get('classification_confidence'):.2f}`")
        
        alt_cats = alert.get("alternative_categories", [])
        if alt_cats:
            st.write("Alternative Classes:")
            for a in alt_cats[:2]:
                st.write(f"- `{a['category']}`: {a['confidence']:.2f}")
                
        st.divider()
        st.subheader("Contextual Recommendation")
        st.info(alert.get("recommended_action", "No recommendation provided."))
        
    with col2:
        # Engine scores
        st.subheader("Detection Engine Contributions")
        engines = alert.get("engine_scores", {})
        if engines:
            df_eng = pd.DataFrame(list(engines.items()), columns=["Engine", "Risk Points"])
            fig = px.bar(
                df_eng, x="Risk Points", y="Engine", orientation="h",
                color="Risk Points", color_continuous_scale="Reds",
                template="plotly_dark", range_x=[0, 100]
            )
            st.plotly_chart(fig, use_container_width=True)
            
        st.divider()
        st.subheader("Triggered Rules Evidence")
        reasons = alert.get("top_reasons", [])
        if reasons:
            for r in reasons:
                st.markdown(f"🚨 **Rule match**: *{r}*")
        else:
            st.text("No static rules triggered. Flagged exclusively by unsupervised anomalies.")
            
        st.divider()
        st.subheader("Historical Behavioral Baseline Comparisons")
        comparisons = alert.get("historical_comparisons", [])
        if comparisons:
            df_comp = pd.DataFrame(comparisons)
            df_comp.columns = ["Feature", "Current Event Value", "Historical Baseline Profile", "Deviation Score"]
            st.dataframe(df_comp, use_container_width=True, hide_index=True)
        else:
            st.text("No specific deviations found.")

    st.divider()
    
    # Bottom section: Sequence details and Analyst actions
    col_bot_l, col_bot_r = st.columns([2, 1])
    
    with col_bot_l:
        st.subheader("Event Sequence Timeline Context (Last 10 Actions)")
        seq_ctx = alert.get("sequence_context", {})
        if seq_ctx:
            st.write(f"Sequence Length: {seq_ctx.get('sequence_length')}, Privileged Actions: {seq_ctx.get('privileged_actions')}, Rare Transitions: {seq_ctx.get('rare_transitions')}")
            summary = seq_ctx.get("sequence_summary", [])
            if summary:
                # Format horizontal flow diagram using arrows
                flow_text = " → ".join([f"`{a}`" for a in summary])
                st.markdown(f"**Action Sequence Flow:**\n\n{flow_text}")
        else:
            st.text("No sequence context.")
            
    with col_bot_r:
        st.subheader("Analyst Actions & Feedback Loop")
        feedback_cat = st.selectbox(
            "Submit Feedback",
            ["Confirm Threat", "False Positive", "Expected Behaviour", "Needs Investigation", "Escalate"]
        )
        feedback_notes = st.text_area("Forensic Investigation Notes", placeholder="Provide rationale for classification update...")
        
        if st.button("Submit Feedback & Close Alert"):
            if client.submit_feedback(alert_id, feedback_cat, feedback_notes):
                # Update status
                client.update_alert_status(alert_id, "Closed", feedback_cat)
                st.success("Feedback submitted and alert marked as Closed.")
                st.session_state.selected_alert_id = None
                st.rerun()
            else:
                st.error("Failed to submit feedback.")
