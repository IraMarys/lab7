package edu.pzks.security25;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class AccessTests {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void admin_can_access_adminMetrics() throws Exception {
        mockMvc.perform(get("/api/v1/admin/metrics")
                .with(user("admin").roles("ADMIN","MANAGER","USER")
                        .authorities("ITEM_READ","ITEM_WRITE","AUDIT_READ","FINANCE_READ")))
                .andExpect(status().isOk())
                .andExpect(content().string("ADMIN metrics"));
    }

    @Test
    void manager_cannot_access_adminMetrics() throws Exception {
        mockMvc.perform(get("/api/v1/admin/metrics")
                .with(user("manager").roles("MANAGER","USER")
                        .authorities("ITEM_READ","ITEM_WRITE")))
                .andExpect(status().isForbidden());
    }

    @Test
    void manager_can_access_managerReport() throws Exception {
        mockMvc.perform(get("/api/v1/manager/report")
                .with(user("manager").roles("MANAGER","USER")
                        .authorities("ITEM_READ","ITEM_WRITE")))
                .andExpect(status().isOk())
                .andExpect(content().string("MANAGER report"));
    }

    @Test
    void user_cannot_access_managerReport() throws Exception {
        mockMvc.perform(get("/api/v1/manager/report")
                .with(user("user").roles("USER")
                        .authorities("ITEM_READ")))
                .andExpect(status().isForbidden());
    }

    @Test
    void auditor_can_access_itemsList() throws Exception {
        mockMvc.perform(get("/api/v1/items/list")
                .with(user("auditor").roles("AUDITOR")
                        .authorities("ITEM_READ","AUDIT_READ")))
                .andExpect(status().isOk());
    }

    @Test
    void user_cannot_access_auditLogs() throws Exception {
        mockMvc.perform(get("/api/v1/audit/logs")
                .with(user("user").roles("USER")
                        .authorities("ITEM_READ")))
                .andExpect(status().isForbidden());
    }

    @Test
    void admin_can_access_auditSummary() throws Exception {
        mockMvc.perform(get("/api/v1/audit/summary")
                .with(user("admin").roles("ADMIN","MANAGER","USER")
                        .authorities("ITEM_READ","ITEM_WRITE","AUDIT_READ","FINANCE_READ")))
                .andExpect(status().isOk())
                .andExpect(content().string("AUDIT summary"));
    }

    @Test
    void admin_can_access_financeBalance() throws Exception {
        mockMvc.perform(get("/api/v1/finance/balance")
                .with(user("admin").roles("ADMIN","MANAGER","USER")
                        .authorities("ITEM_READ","ITEM_WRITE","AUDIT_READ","FINANCE_READ")))
                .andExpect(status().isOk())
                .andExpect(content().json("{\"balance\":1000}"));
    }

    @Test
    void user_can_access_userDashboard() throws Exception {
        mockMvc.perform(get("/api/v1/user/dashboard")
                .with(user("user").roles("USER")
                        .authorities("ITEM_READ")))
                .andExpect(status().isOk())
                .andExpect(content().string("USER dashboard"));
    }

    @Test
    void manager_post_itemsCreate_with_csrf() throws Exception {
        mockMvc.perform(post("/api/v1/items/create")
                .with(user("manager").roles("MANAGER","USER")
                        .authorities("ITEM_READ","ITEM_WRITE"))
                .with(csrf())
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"n\":\"x\"}"))
                .andExpect(status().isOk())
                .andExpect(content().string("Item created"));
    }
}
