#include <engine/models/notification/notification.hpp>

namespace linuxplorer::engine::models::notification {
	std::atomic<std::uint64_t> toast_notification::s_id_prefix{ 0 };

	notification_state notification_completion_state::get(std::memory_order order) const noexcept {
		return this->m_state.load(order);
	}

	void notification_completion_state::set(notification_state new_state, std::memory_order order) noexcept {
		this->m_state.store(new_state, order);
	}

	void notification_completion_state::wait(std::memory_order order) noexcept {
		this->m_state.wait(notification_state::pending, order);
	}

	toast_notification::toast_notification(const WinToastLib::WinToastTemplate& toast_template, std::unique_ptr<models::notification::notification_handler> handler) :
		m_id(s_id_prefix.fetch_add(1, std::memory_order::relaxed)), m_template(toast_template),
		m_handler(std::move(handler)), m_completion_state(new notification_completion_state())
	{
		this->m_handler->supersede_completion_state(this->m_completion_state);
	}

	std::uint64_t toast_notification::get_id() const noexcept {
		return this->m_id;
	}

	const WinToastLib::WinToastTemplate& toast_notification::get_template() const noexcept {
		return this->m_template;
	}

	bool toast_notification::has_handler_expired() const noexcept {
		return this->m_handler != nullptr;
	}

	std::unique_ptr<models::notification::notification_handler> toast_notification::release_handler() noexcept {
		return this->has_handler_expired() ? std::move(this->m_handler) : nullptr;
	}

	std::weak_ptr<notification_completion_state> toast_notification::get_completion_state() const noexcept {
		return this->m_completion_state;
	}
}