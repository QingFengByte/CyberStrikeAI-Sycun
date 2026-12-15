export function modelChannelName(id, channel) {
    return channel?.name?.trim() || id;
}

export function modelChannelOptions(channels) {
    const options = channels.map(([value, channel]) => ({ value, name: modelChannelName(value, channel) }));
    const counts = new Map();
    for (const { name } of options) {
        counts.set(name, (counts.get(name) || 0) + 1);
    }
    return options.map(({ value, name }) => ({
        value,
        name,
        label: counts.get(name) > 1 ? `${name} · ID ${value}` : name
    }));
}

export function selectedModelChannelName(option) {
    return option.name || option.label;
}

export function normalizeModelChannelId(raw) {
    return String(raw || '')
        .trim()
        .toLowerCase()
        .replace(/_/g, '-')
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '');
}

export function resolveVisionChannel(config, rawChannelId = '') {
    const channels = config?.ai?.channels || {};
    const defaultId = config?.ai?.default_channel || '';
    const explicitId = String(rawChannelId || '').trim();

    if (explicitId) {
        const normalized = normalizeModelChannelId(explicitId);
        const entry = Object.hasOwn(channels, explicitId)
            ? [explicitId, channels[explicitId]]
            : Object.entries(channels).find(([id]) => normalizeModelChannelId(id) === normalized);
        if (entry) {
            const [id, ch] = entry;
            return {
                channelId: id,
                explicit: true,
                missing: false,
                displayName: modelChannelName(id, ch),
                imageInput: ch?.image_input || '',
                openai: {
                    provider: ch?.provider || 'openai_compatible',
                    base_url: ch?.base_url || '',
                    api_key: ch?.api_key || '',
                    model: ch?.model || ''
                }
            };
        }
        return {
            channelId: explicitId,
            explicit: true,
            missing: true,
            displayName: explicitId,
            imageInput: '',
            openai: {
                provider: 'openai_compatible',
                base_url: '',
                api_key: '',
                model: ''
            }
        };
    }

    if (defaultId && Object.hasOwn(channels, defaultId)) {
        const ch = channels[defaultId];
        return {
            channelId: defaultId,
            explicit: false,
            missing: false,
            displayName: modelChannelName(defaultId, ch),
            imageInput: ch?.image_input || '',
            openai: {
                provider: ch?.provider || 'openai_compatible',
                base_url: ch?.base_url || '',
                api_key: ch?.api_key || '',
                model: ch?.model || ''
            }
        };
    }

    const oa = config?.openai || {};
    return {
        channelId: '',
        explicit: false,
        missing: false,
        displayName: oa.model || '',
        imageInput: oa.image_input || '',
        openai: {
            provider: oa.provider || 'openai_compatible',
            base_url: oa.base_url || '',
            api_key: oa.api_key || '',
            model: oa.model || ''
        }
    };
}

export function resolveEffectiveVision(config, vision = config?.vision) {
    const v = vision || {};
    const enabled = Boolean(v.enabled);
    const channel = resolveVisionChannel(config, v.channel_id);
    const explicitModel = String(v.model || '').trim();
    const model = explicitModel || (channel.missing ? '' : String(channel.openai.model || '').trim());
    const ready = Boolean(enabled && !channel.missing && model);
    return { enabled, ready, model, explicitModel, channel };
}

export function isKnownTextOnlyChannelModel(config, channel) {
    if (!channel || channel.missing) return false;
    if (channel.imageInput === 'enabled') return false;
    if (channel.imageInput === 'disabled') return true;
    const defaultCap = config?.image_input_defaults?.[channel.channelId];
    if (defaultCap === true) return false;
    if (defaultCap === false) return true;
    const model = String(channel.openai?.model || '').trim().toLowerCase();
    const baseUrl = String(channel.openai?.base_url || '').trim().toLowerCase();
    if (baseUrl.includes('api.deepseek.com') && ['deepseek-chat', 'deepseek-reasoner'].includes(model)) {
        return true;
    }
    return false;
}
