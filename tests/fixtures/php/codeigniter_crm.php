<?php
/**
 * CodeIgniter / Perfex-CRM-style controller fixture for the structural
 * analyzers (access control, CSRF, crypto). Deliberately vulnerable.
 */

class Invoices extends Admin_Controller {

    // Broken access control + IDOR + CSRF: request-keyed delete, no auth guard.
    public function delete($id) {
        $id = $this->input->get('id');
        $this->db->where('id', $id);
        $this->db->delete('invoices');
    }

    // IDOR read candidate: request-keyed lookup, no authorization check.
    public function view() {
        $id = $this->input->get('id');
        $row = $this->db->get_where('invoices', array('id' => $id));
    }

    // Guarded: staff_can() + access_denied() -> NOT an access-control finding.
    public function safe_delete() {
        if (!staff_can('invoices', 'delete')) {
            access_denied('invoices');
        }
        $id = $this->input->post('id');
        $this->db->where('id', $id);
        $this->db->delete('invoices');
    }

    // Weak crypto: md5 on a password, and a loose == comparison of the hash.
    public function login() {
        $password = $this->input->post('password');
        $stored = $this->get_hash();
        if (md5($password) == $stored) {
            $this->set_session();
        }
    }
}
