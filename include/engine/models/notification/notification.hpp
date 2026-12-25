#ifndef LINUXPLORER_ENGINE_NOTIFICATION_HPP_
#define LINUXPLORER_ENGINE_NOTIFICATION_HPP_

#include <engine/enginefwd.hpp>

#include <cstdint>
#include <atomic>

#include <engine/models/notification/notification_handler.hpp>

#include <WinToastLib.h>

namespace linuxplorer::engine::models::notification {
	class LINUXPLORER_ENGINE_API toast_notification {
	private:
		static std::atomic<std::uint64_t> s_id_prefix;
	private:
		std::uint64_t m_id;
		WinToastLib::WinToastTemplate m_template;
		std::unique_ptr<models::notification::notification_handler> m_handler;
		std::shared_ptr<notification_completion_state> m_completion_state;
	public:
		toast_notification(const WinToastLib::WinToastTemplate& toast_template, std::unique_ptr<models::notification::notification_handler> handler);
		toast_notification(const toast_notification& lhs) = delete;
		toast_notification(toast_notification&& rhs) = default;

		std::uint64_t get_id() const noexcept;
		const WinToastLib::WinToastTemplate& get_template() const noexcept;
		bool has_handler_expired() const noexcept;
		std::unique_ptr<models::notification::notification_handler> release_handler() noexcept;
		std::weak_ptr<notification_completion_state> get_completion_state() const noexcept;
	};
}

#endif // LINUXPLORER_ENGINE_NOTIFICATION_HPP_