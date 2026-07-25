import streamlit as st
import pandas as pd
from cyversec.dashboard.api_client import APIClient

def render_analyst_feedback(client: APIClient):
    st.markdown("<h1 style='color: #82a1ff;'>Analyst Feedback Logs</h1>", unsafe_allow_html=True)
    st.markdown("Audit trails of feedback submitted by SOC analysts for closed alert calibrations.")
    st.divider()
    
    # 1. Fetch feedbacks
    feedbacks = client.get_feedbacks()
    if not feedbacks:
        st.info("No feedbacks submitted yet. Go to 'Alert Queue' or 'Alert Investigation' to submit feedback on active alerts.")
        return
        
    df_fb = pd.DataFrame(feedbacks)
    df_fb.columns = ["Feedback ID", "Alert ID", "Feedback Decision", "Notes", "Analyst", "Timestamp"]
    
    st.write(f"Logged {len(df_fb)} feedback entries:")
    st.dataframe(df_fb, use_container_width=True, hide_index=True)
