package com.xinyv.median.tailnet;

import android.content.Context;

public final class TailnetGatewayImplFactory {
    private static volatile TailnetGateway instance;

    private TailnetGatewayImplFactory() {}

    public static TailnetGateway create(Context context) {
        TailnetGateway current = instance;
        if (current != null) return current;
        synchronized (TailnetGatewayImplFactory.class) {
            current = instance;
            if (current == null) {
                current = new TailnetController(context.getApplicationContext());
                instance = current;
            }
            return current;
        }
    }
}
