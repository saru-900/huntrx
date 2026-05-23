import streamlit as st
from langchain.schema import HumanMessage, SystemMessage, AIMessage
from langchain.chat_models import ChatOpenAI
from dotenv import load_dotenv
import os

# Load environment variables (API keys)
load_dotenv()

# Initialize OpenAI chat model (ensure your OpenAI API key is set in .env)
chat = ChatOpenAI(temperature=0.5)

# Set up Streamlit UI
st.set_page_config(page_title="Conversational Q&A Chatbot")
st.header("Hey, Let's Chat")

# Initialize session state for storing conversation history
if 'flowmessages' not in st.session_state:
    st.session_state['flowmessages'] = [
        SystemMessage(content="You are a comedian AI assistant.")  # You can modify this as per your use case
    ]

# Function to load the OpenAI model and get responses
def get_chatmodel_response(question):
    # Ensure the user's input isn't empty before appending to the conversation
    if question.strip():
        st.session_state['flowmessages'].append(HumanMessage(content=question))
        answer = chat(st.session_state['flowmessages'])
        st.session_state['flowmessages'].append(AIMessage(content=answer.content))
        return answer.content
    else:
        return "Please ask a question to continue the conversation."

# User input field for asking a question
input = st.text_input("Ask your question:", key="input")

# Submit button for asking the question
submit = st.button("Ask the question")

# Handle the button click and generate the response
if submit:
    response = get_chatmodel_response(input)
    st.subheader("The Response is:")
    st.write(response)
