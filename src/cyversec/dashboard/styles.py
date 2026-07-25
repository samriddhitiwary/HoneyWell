import streamlit as st

def apply_custom_styles():
    """Injects premium dark-mode operations CSS rules into the Streamlit app instance."""
    st.markdown(
        """
        <style>
        /* Modern theme customizations */
        .reportview-container {
            background: #0f111a;
            color: #eceef4;
        }
        
        /* Metric cards custom styling */
        .metric-card {
            background: rgba(30, 34, 51, 0.6);
            border: 1px solid rgba(255, 255, 255, 0.05);
            border-radius: 10px;
            padding: 20px;
            box-shadow: 0 4px 6px rgba(0, 0, 0, 0.2);
            text-align: center;
        }
        
        .metric-value {
            font-size: 2.2rem;
            font-weight: 700;
            color: #82a1ff;
            margin-bottom: 5px;
        }
        
        .metric-label {
            font-size: 0.9rem;
            color: #a6accd;
            text-transform: uppercase;
            letter-spacing: 1px;
        }
        
        /* Risk level badges */
        .risk-badge {
            padding: 5px 12px;
            border-radius: 15px;
            font-weight: 600;
            font-size: 0.85rem;
            text-align: center;
            display: inline-block;
        }
        
        .risk-low {
            background-color: rgba(76, 175, 80, 0.2);
            color: #4CAF50;
            border: 1px solid #4CAF50;
        }
        
        .risk-medium {
            background-color: rgba(255, 152, 0, 0.2);
            color: #FF9800;
            border: 1px solid #FF9800;
        }
        
        .risk-high {
            background-color: rgba(244, 67, 54, 0.2);
            color: #F44336;
            border: 1px solid #F44336;
        }
        
        .risk-very-high {
            background-color: rgba(156, 39, 176, 0.2);
            color: #9C27B0;
            border: 1px solid #9C27B0;
        }
        
        .risk-critical {
            background-color: rgba(233, 30, 99, 0.25);
            color: #E91E63;
            border: 1px solid #E91E63;
            animation: pulse 2s infinite;
        }
        
        @keyframes pulse {
            0% { box-shadow: 0 0 0 0 rgba(233, 30, 99, 0.4); }
            70% { box-shadow: 0 0 0 10px rgba(233, 30, 99, 0); }
            100% { box-shadow: 0 0 0 0 rgba(233, 30, 99, 0); }
        }
        </style>
        """,
        unsafe_allow_html=True
    )
