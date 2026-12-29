async function hashPassword(password, salt) {
    const encoder = new TextEncoder();

    const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(password),
        "PBKDF2",
        false,
        ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits(
        {
            name: "PBKDF2",
            salt: encoder.encode(salt),
            iterations: 100000,
            hash: "SHA-256"
        },
        key,
        256
    );

    return Array.from(new Uint8Array(bits))
        .map(b => b.toString(16).padStart(2, "0"))
        .join("");
}

function randomCode(length = 5) {
    const bytes = crypto.getRandomValues(new Uint8Array(length));

    return Array.from(bytes)
        .map(b => (b % 36).toString(36))
        .join("");
}

function json(data, status = 200) {
    return Response.json(data, { status });
}

export default {
    async fetch(request, env) {
        const url = new URL(request.url);

        // Backend health check
        if (url.pathname === "/api/health") {
            return json({
                success: true,
                message: "CardsByNaman Backend is running!"
            });
        }

        // Publish birthday website
        if (url.pathname === "/api/publish" && request.method === "POST") {
            try {
                const data = await request.json();

                const {
                    personName,
                    birthdayDate,
                    passcode,
                    calendarPassword,
                    siteData
                } = data;

                if (
                    typeof personName !== "string" ||
                    !personName.trim() ||
                    typeof birthdayDate !== "string" ||
                    !/^\d{4}-\d{2}-\d{2}$/.test(birthdayDate) ||
                    typeof passcode !== "string" ||
                    !/^\d{4}$/.test(passcode) ||
                    typeof calendarPassword !== "string" ||
                    !calendarPassword.trim() ||
                    !siteData ||
                    typeof siteData !== "object" ||
                    Array.isArray(siteData)
                ) {
                    return json({
                        success: false,
                        message: "Invalid website information."
                    }, 400);
                }

                const siteDataString = JSON.stringify(siteData);

                if (siteDataString.length > 500000) {
                    return json({
                        success: false,
                        message: "Website data is too large."
                    }, 413);
                }

                const salt = randomCode(32);

                const passcodeHash = await hashPassword(passcode, salt);
                const calendarHash = await hashPassword(
                    calendarPassword,
                    salt
                );

                const nameSlug = personName
                    .toLowerCase()
                    .trim()
                    .replace(/[^a-z0-9]+/g, "-")
                    .replace(/^-|-$/g, "")
                    .slice(0, 25) || "birthday";

                let slug;
                let saved = false;

                for (let i = 0; i < 5; i++) {
                    slug = `${nameSlug}-${randomCode(6)}`;

                    const result = await env.DB.prepare(`
                        INSERT INTO websites (
                            slug,
                            person_name,
                            birthday_date,
                            passcode_hash,
                            calendar_password_hash,
                            password_salt,
                            site_data
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    `).bind(
                        slug,
                        personName.trim(),
                        birthdayDate,
                        passcodeHash,
                        calendarHash,
                        salt,
                        siteDataString
                    ).run();

                    if (result.success) {
                        saved = true;
                        break;
                    }
                }

                if (!saved) {
                    return json({
                        success: false,
                        message: "Website could not be published."
                    }, 500);
                }

                return json({
                    success: true,
                    message: "Website published successfully!",
                    slug: slug,
                    url: `${url.origin}/${slug}`
                }, 201);

            } catch (error) {
                return json({
                    success: false,
                    message: "Server error while publishing."
                }, 500);
            }
        }

        // Load published website
        if (
            url.pathname.startsWith("/api/site/") &&
            request.method === "GET"
        ) {
            try {
                const slug = url.pathname.slice("/api/site/".length);

                const site = await env.DB.prepare(`
                    SELECT slug, person_name, birthday_date, site_data
                    FROM websites
                    WHERE slug = ?
                `).bind(slug).first();

                if (!site) {
                    return json({
                        success: false,
                        message: "Website not found."
                    }, 404);
                }

                return json({
                    success: true,
                    website: {
                        slug: site.slug,
                        personName: site.person_name,
                        birthdayDate: site.birthday_date,
                        siteData: JSON.parse(site.site_data)
                    }
                });

            } catch (error) {
                return json({
                    success: false,
                    message: "Could not load website."
                }, 500);
            }
        }

        // Serve normal website pages
        return env.ASSETS.fetch(request);
    }
};
