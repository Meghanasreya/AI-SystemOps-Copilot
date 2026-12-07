            health = client.health(model=model_choice)
            st.success("FastAPI Backend: Connected")
            ollama_info = health.get("ollama", {})
            if ollama_info.get("reachable"):
                if ollama_info.get("model_available"):
                    st.success(f"Ollama ({model_choice}): Ready")
                else:
                    st.warning(
                        f"Ollama connected, but `{model_choice}` not pulled. "
                        f"Run: `ollama pull {model_choice}`"
                    )
            else:
                st.warning("Ollama: Offline (Fallback Mode Active)")
        except BackendAPIError:
            st.error("FastAPI Backend: Disconnected")
            st.code("uvicorn backend.main:app --reload", language="bash")

        st.caption("All operations are strictly read-only. Telemetry & security datasets are simulated.")

    if selected_page == "Overview Dashboard":
        render_dashboard_page(client, selected_model=model_choice)
    elif selected_page == "AI Copilot":
        render_chat_page(client, selected_model=model_choice)
    elif selected_page == "Network Monitor":
        render_network_page(client)
    elif selected_page == "Security Center":
        render_security_page(client, selected_model=model_choice)
    elif selected_page == "Log Analyzer":
        render_logs_page(client, selected_model=model_choice)
    elif selected_page == "Knowledge Base":
        render_knowledge_base_page(client)
    elif selected_page == "Incident Reports":
        render_reports_page(client, selected_model=model_choice)
    elif selected_page == "About Project":
        render_about_page()


if __name__ == "__main__":
    main()
