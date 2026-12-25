#ifndef LINUXPLORER_ENGINE_NOTIFICATION_CONTEXT_HPP_
#define LINUXPLORER_ENGINE_NOTIFICATION_CONTEXT_HPP_

#include <engine/enginefwd.hpp>

#include <deque>
#include <mutex>
#include <optional>
#include <shared_mutex>

#include <engine/models/notification/notification.hpp>
#include <engine/win32/handle.hpp>

#include <wintoastlib.h>

namespace linuxplorer::engine::contexts {
	class LINUXPLORER_ENGINE_API notification_context {
	private:
		using this_t = notification_context;
		static std::shared_mutex s_notifications_mutex;
		static std::deque<models::notification::toast_notification> s_notifications;
		static win32::unique_event_handle s_notification_requested_event;
		static std::shared_mutex s_event_mutex;
		static const win32::unique_event_handle& acquire_notification_event();
	public:
		notification_context() = delete;
		notification_context(const notification_context&) = delete;
		notification_context(notification_context&&) = delete;
		~notification_context() = delete;

		static void request_issue(models::notification::toast_notification notification);
		static std::optional<models::notification::toast_notification> dequeue_notification();
		static bool is_notification_empty() noexcept;
		static const win32::unique_event_handle& get_event() noexcept;
	};
}

#endif // LINUXPLORER_ENGINE_NOTIFICATION_CONTEXT_HPP_