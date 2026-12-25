#include <engine/contexts/notification_context.hpp>

#include <engine/exceptions/abnormal_systems.hpp>

namespace linuxplorer::engine::contexts {
	std::shared_mutex notification_context::s_notifications_mutex{};
	std::deque<models::notification::toast_notification> notification_context::s_notifications{};
	win32::unique_event_handle notification_context::s_notification_requested_event{};
	std::shared_mutex notification_context::s_event_mutex{};

	const win32::unique_event_handle& notification_context::acquire_notification_event() {
		{
			std::shared_lock lock(this_t::s_event_mutex);
			if (!this_t::s_notification_requested_event) {
				lock.unlock();
				std::unique_lock xlock(this_t::s_event_mutex);
				this_t::s_notification_requested_event = ::CreateEventW(nullptr, true, false, nullptr);
				if (!this_t::s_notification_requested_event) {
					std::error_code ec(::GetLastError(), std::system_category());
					throw exceptions::fatal_runtime_exception(
						exceptions::runtime_error_domain::toast,
						"Failed to create an event for notification queue. (Win32: {}({}))",
						ec.message(),
						ec.value()
					);
				}
				xlock.unlock();
			}
		}
		
		return this_t::s_notification_requested_event;
	}

	void notification_context::request_issue(models::notification::toast_notification notification) {
		std::unique_lock lock(this_t::s_notifications_mutex);
		this_t::s_notifications.push_back(std::move(notification));
		::SetEvent(this_t::s_notification_requested_event.get());
	}

	std::optional<models::notification::toast_notification> notification_context::dequeue_notification() {
		std::unique_lock lock(this_t::s_notifications_mutex);;
		if (this_t::s_notifications.empty()) {
			return std::nullopt;
		}

		models::notification::toast_notification notification(std::move(this_t::s_notifications.front()));
		this_t::s_notifications.pop_front();

		if (this_t::s_notifications.empty()) {
			::ResetEvent(this_t::s_notification_requested_event.get());
		}

		return notification;
	}

	bool notification_context::is_notification_empty() noexcept {
		std::shared_lock lock(this_t::s_notifications_mutex);
		return this_t::s_notifications.empty();
	}

	const win32::unique_event_handle& notification_context::get_event() noexcept {
		if (!this_t::s_notification_requested_event) this_t::acquire_notification_event();
		return this_t::s_notification_requested_event;
	}
}