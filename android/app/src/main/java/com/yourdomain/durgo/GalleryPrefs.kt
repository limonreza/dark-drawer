package com.yourdomain.durgo

import android.content.Context

/**
 * Device-local gallery ordering cache.
 *
 * The vault wire format stores items sorted by their random file ID and has no
 * per-item added timestamp (adding one would be a wire-format change). To show
 * newly added items first without changing the format or crypto, this store
 * keeps a monotonic order number per random file ID in app-private
 * SharedPreferences.
 *
 * Privacy scope: it contains only random 16-byte file IDs (hex) and integer
 * order numbers — never names, paths, timestamps-as-content, credentials or
 * media. It is not part of any bundle/backup export and is removed by app
 * data clear / full wipe. After a wipe-and-restore the local order is gone, so
 * restored items fall back to a stable manifest order until new items are
 * added on this device.
 */
class GalleryRecencyStore(context: Context) {
  private val prefs = context.applicationContext
    .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

  /**
   * Returns an order value for every given file ID. IDs seen for the first
   * time are appended after all previously known IDs, in the iteration order
   * supplied by the caller (manifest order). Newly imported IDs therefore get
   * the highest order and sort first.
   */
  fun ordersFor(idsInManifestOrder: List<String>): Map<String, Long> {
    val result = LinkedHashMap<String, Long>(idsInManifestOrder.size)
    var counter = prefs.getLong(KEY_COUNTER, 0L)
    val newlySeen = ArrayList<Pair<String, Long>>()
    for (id in idsInManifestOrder) {
      val key = orderKey(id)
      val existing = prefs.getLong(key, MISSING)
      if (existing == MISSING) {
        counter += 1L
        newlySeen.add(id to counter)
        result[id] = counter
      } else {
        result[id] = existing
        if (existing > counter) counter = existing
      }
    }
    if (newlySeen.isNotEmpty()) {
      prefs.edit().apply {
        putLong(KEY_COUNTER, counter)
        for ((id, order) in newlySeen) putLong(orderKey(id), order)
      }.apply()
    }
    return result
  }

  /** Drops all device-local ordering data (used by full wipe / restore). */
  fun clear() {
    prefs.edit().clear().apply()
  }

  /** Explicitly marks one file as the most recently added (after import). */
  fun markNewest(id: String) {
    var counter = prefs.getLong(KEY_COUNTER, 0L) + 1L
    prefs.edit()
      .putLong(KEY_COUNTER, counter)
      .putLong(orderKey(id), counter)
      .apply()
  }

  companion object {
    private const val PREFS_NAME = "durgo-gallery-ui"
    private const val KEY_COUNTER = "order_counter"
    private const val MISSING = Long.MIN_VALUE
    private fun orderKey(id: String) = "order_$id"
  }
}
