#include <engine/models/notification/notification_handler.hpp>

namespace linuxplorer::engine::models::notification {
	void notification_handler::toastActivated() const {
		this->m_completion_state->set(notification_state::activated);
		this->on_activated();
	}

	void notification_handler::toastActivated(int actionIndex) const {
		this->m_completion_state->set(notification_state::activated);
		this->on_activated(actionIndex);
	}

	void notification_handler::toastActivated(std::wstring response) const {
		this->m_completion_state->set(notification_state::activated);
		this->on_activated(response);
	}

	void notification_handler::toastDismissed(WinToastLib::IWinToastHandler::WinToastDismissalReason state) const {
		this->m_completion_state->set(notification_state::dismissed);
		this->on_dismissed(state);
	}

	void notification_handler::toastFailed() const {
		this->m_completion_state->set(notification_state::failed);
		this->on_failed();
	}

	void notification_handler::supersede_completion_state(std::weak_ptr<notification_completion_state> completion_state) noexcept {
		this->m_completion_state.reset();
		this->m_completion_state = completion_state.lock();
	}
}